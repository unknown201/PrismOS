//! Bookkeeping for the parts of a mapping that survive an unmap.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span { pub start: u64, pub pages: u64, pub offset: u64 }

pub fn remaining(mapping: Span, start: u64, end: u64) -> (Option<Span>, Option<Span>) {
    let map_end = mapping.start + mapping.pages * 4096;
    let left_end = start.min(map_end);
    let right_start = end.max(mapping.start);
    let left = (mapping.start < left_end).then(|| Span { start: mapping.start, pages: (left_end - mapping.start) / 4096, offset: mapping.offset });
    let right = (right_start < map_end).then(|| Span { start: right_start, pages: (map_end - right_start) / 4096, offset: mapping.offset + (right_start - mapping.start) / 4096 });
    (left, right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_unmaps_keep_only_live_pages_and_correct_frame_offsets() {
        let original = Span { start: 0x1000, pages: 8, offset: 11 };
        let (left, right) = remaining(original, 0x3000, 0x6000);
        assert_eq!(left, Some(Span { start: 0x1000, pages: 2, offset: 11 }));
        assert_eq!(right, Some(Span { start: 0x6000, pages: 3, offset: 16 }));
        assert_eq!(remaining(left.unwrap(), 0x1000, 0x3000), (None, None));
        assert_eq!(remaining(right.unwrap(), 0x6000, 0x9000), (None, None));
    }

    #[test]
    fn exact_full_prefix_suffix_and_disjoint_ranges() {
        let original = Span { start: 0x3000, pages: 3, offset: 2 };
        assert_eq!(remaining(original, 0, 0x10000), (None, None));
        assert_eq!(remaining(original, 0x3000, 0x6000), (None, None));
        assert_eq!(remaining(original, 0x3000, 0x4000), (None, Some(Span { start: 0x4000, pages: 2, offset: 3 })));
        assert_eq!(remaining(original, 0x5000, 0x6000), (Some(Span { start: 0x3000, pages: 2, offset: 2 }), None));
        assert_eq!(remaining(original, 0, 0x3000), (None, Some(original)));
        assert_eq!(remaining(original, 0x6000, 0x7000), (Some(original), None));
    }
}
