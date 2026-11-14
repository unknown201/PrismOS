//! 802.1Q on Ethernet frames (destination, source, [TPID 0x8100, TCI], EtherType, ...).
//!
//! A VLAN is a security boundary, so classification is strict: a frame with a service tag
//! (802.1ad, `0x88a8`) or a second customer tag is dropped rather than looked into, and
//! VID 4095 (reserved) is dropped. VID 0 (a priority tag, no VLAN) counts as untagged.

/// The customer tag (802.1Q).
pub const TPID: u16 = 0x8100;
/// The service tag (802.1ad, QinQ): never accepted.
pub const TPID_QINQ: u16 = 0x88a8;
/// Bytes a tag adds to a frame.
pub const TAG_LEN: usize = 4;
/// The highest VLAN id an interface can be on (4095 is reserved).
pub const MAX_VID: u16 = 4094;

/// What a received frame is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// No tag: the untagged LAN.
    Untagged,
    /// A tag with VID 0 (priority only): the untagged LAN once the tag is removed.
    Priority,
    /// A tag for this VLAN (1..=4094): only that VLAN's interfaces may see it, untagged.
    Tagged(u16),
    /// Too short, double tagged, a service tag or a reserved VID.
    Drop,
}

fn ethertype(frame: &[u8], at: usize) -> Option<u16> {
    frame.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Classify a frame from the wire.
pub fn classify(frame: &[u8]) -> Class {
    match ethertype(frame, 12) {
        None => Class::Drop,
        Some(TPID_QINQ) => Class::Drop,
        Some(TPID) => {
            let (Some(tci), Some(inner)) = (ethertype(frame, 14), ethertype(frame, 16)) else {
                return Class::Drop;
            };
            if inner == TPID || inner == TPID_QINQ {
                return Class::Drop;
            }
            match tci & 0x0fff {
                0 => Class::Priority,
                0x0fff => Class::Drop,
                vid => Class::Tagged(vid),
            }
        }
        Some(_) => Class::Untagged,
    }
}

/// The frame without its tag, written to `out`. Returns the length, or None when `frame`
/// has no tag or `out` is too small.
pub fn strip_into(frame: &[u8], out: &mut [u8]) -> Option<usize> {
    if ethertype(frame, 12) != Some(TPID) || frame.len() < 18 {
        return None;
    }
    let len = frame.len() - TAG_LEN;
    let out = out.get_mut(..len)?;
    out[..12].copy_from_slice(&frame[..12]);
    out[12..].copy_from_slice(&frame[16..]);
    Some(len)
}

/// The frame without its tag (a copy), or None when it has none.
pub fn strip(frame: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec![0u8; frame.len().checked_sub(TAG_LEN)?];
    strip_into(frame, &mut out).map(|_| out)
}

/// `frame` (untagged) with a tag for `vid` (priority 0) inserted after the source MAC,
/// written to `out`. Returns the length, or None for a bad VID, a frame without an
/// EtherType, an already tagged frame or a too small `out`.
pub fn insert_into(frame: &[u8], vid: u16, out: &mut [u8]) -> Option<usize> {
    if vid == 0 || vid > MAX_VID || frame.len() < 14 {
        return None;
    }
    if matches!(ethertype(frame, 12), Some(TPID | TPID_QINQ)) {
        return None;
    }
    let len = frame.len() + TAG_LEN;
    let out = out.get_mut(..len)?;
    out[..12].copy_from_slice(&frame[..12]);
    out[12..14].copy_from_slice(&TPID.to_be_bytes());
    out[14..16].copy_from_slice(&vid.to_be_bytes());
    out[16..].copy_from_slice(&frame[12..]);
    Some(len)
}

/// `frame` with a tag for `vid` (a copy).
pub fn insert(frame: &[u8], vid: u16) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec![0u8; frame.len() + TAG_LEN];
    insert_into(frame, vid, &mut out).map(|_| out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn frame(ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    fn tagged(tci: u16, inner: u16, body: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&tci.to_be_bytes());
        b.extend_from_slice(&inner.to_be_bytes());
        b.extend_from_slice(body);
        frame(TPID, &b)
    }

    #[test]
    fn classify_frames() {
        assert_eq!(classify(&frame(0x0800, &[0; 20])), Class::Untagged);
        assert_eq!(classify(&frame(0x0806, &[0; 28])), Class::Untagged);
        assert_eq!(classify(&tagged(125, 0x0800, &[0; 20])), Class::Tagged(125));
        // Priority bits do not change the VLAN.
        assert_eq!(classify(&tagged(0xe000 | 125, 0x0800, &[0; 20])), Class::Tagged(125));
        assert_eq!(classify(&tagged(0x2000, 0x0800, &[0; 20])), Class::Priority);
        assert_eq!(classify(&tagged(0x0fff, 0x0800, &[0; 20])), Class::Drop);
        assert_eq!(classify(&tagged(4094, 0x0806, &[0; 28])), Class::Tagged(4094));
    }

    #[test]
    fn classify_drops_double_tags_and_runts() {
        assert_eq!(classify(&frame(TPID_QINQ, &[0, 10, 0x81, 0, 0, 125, 8, 0])), Class::Drop);
        assert_eq!(classify(&tagged(10, TPID, &[0, 125, 8, 0])), Class::Drop);
        assert_eq!(classify(&tagged(10, TPID_QINQ, &[0, 125, 8, 0])), Class::Drop);
        assert_eq!(classify(&[0u8; 13]), Class::Drop);
        // A tag cut short.
        assert_eq!(classify(&frame(TPID, &[0, 125])), Class::Drop);
    }

    #[test]
    fn insert_then_strip_round_trips() {
        let f = frame(0x0800, &[1, 2, 3, 4, 5]);
        let t = insert(&f, 125).unwrap();
        assert_eq!(t.len(), f.len() + TAG_LEN);
        assert_eq!(&t[12..16], &[0x81, 0x00, 0x00, 125]);
        assert_eq!(&t[..12], &f[..12]);
        assert_eq!(classify(&t), Class::Tagged(125));
        assert_eq!(strip(&t).unwrap(), f);
    }

    #[test]
    fn insert_refuses() {
        let f = frame(0x0800, &[0; 4]);
        assert!(insert(&f, 0).is_none());
        assert!(insert(&f, 4095).is_none());
        assert!(insert(&f[..13], 5).is_none());
        let t = insert(&f, 5).unwrap();
        assert!(insert(&t, 6).is_none(), "never double tags");
        let mut small = [0u8; 10];
        assert!(insert_into(&f, 5, &mut small).is_none());
    }

    #[test]
    fn strip_refuses_untagged() {
        assert!(strip(&frame(0x0800, &[0; 20])).is_none());
        let mut out = [0u8; 64];
        assert!(strip_into(&frame(0x0800, &[0; 20]), &mut out).is_none());
    }

    #[test]
    fn full_size_frame() {
        // A 1514-byte frame (MTU 1500) becomes 1518 on the wire.
        let f = frame(0x0800, &[7u8; 1500]);
        let t = insert(&f, 125).unwrap();
        assert_eq!(t.len(), 1518);
        assert_eq!(strip(&t).unwrap().len(), 1514);
    }
}
