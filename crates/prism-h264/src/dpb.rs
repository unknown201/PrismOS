//! Which decoded pictures later ones may refer to (8.2.1 picture order counts, 8.2.5
//! reference marking), for streams of frames: no field pictures. The card reads the slice
//! data and builds the reference lists itself; it has to be told which pictures are
//! references, in which surfaces they are, and their numbers.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Marking, Result, SliceHeader, Sps};

/// The most reference frames a stream can hold (A.3.1: MaxDpbFrames).
pub const MAX_REFS: usize = 16;
/// Surfaces a decoder needs: the references and the picture being decoded.
pub const SURFACES: usize = MAX_REFS + 1;

/// A reference frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ref {
    /// The surface (and co-located area) it was decoded into.
    pub surface: u8,
    /// Its place in the card's DPB array, fixed while it is a reference.
    pub entry: u8,
    /// `frame_num` for a short-term reference, `LongTermFrameIdx` for a long-term one.
    pub frame_num: u16,
    pub long_term: bool,
    /// Top and bottom field order counts.
    pub poc: [i32; 2],
}

/// The reference frames of a stream and the counters picture order is derived from.
#[derive(Clone, Debug, Default)]
pub struct Dpb {
    pub refs: Vec<Ref>,
    prev_poc_msb: i32,
    prev_poc_lsb: i32,
    prev_frame_num: u32,
    prev_frame_num_offset: u32,
}

impl Dpb {
    /// The field order counts of the picture `h` starts (8.2.1). Call once per picture, in
    /// decoding order.
    pub fn poc(&mut self, sps: &Sps, h: &SliceHeader) -> Result<[i32; 2]> {
        if h.field_pic || sps.mb_adaptive_frame_field {
            return Err(String::from("field pictures are not supported"));
        }
        let max_frame_num = 1u32 << (sps.log2_max_frame_num_minus4 + 4);
        match sps.pic_order_cnt_type {
            0 => {
                if h.idr {
                    (self.prev_poc_msb, self.prev_poc_lsb) = (0, 0);
                }
                let max_lsb = 1i32 << (sps.log2_max_pic_order_cnt_lsb_minus4 + 4);
                let lsb = h.pic_order_cnt_lsb as i32;
                let msb = if lsb < self.prev_poc_lsb && self.prev_poc_lsb - lsb >= max_lsb / 2 {
                    self.prev_poc_msb.wrapping_add(max_lsb)
                } else if lsb > self.prev_poc_lsb && lsb - self.prev_poc_lsb > max_lsb / 2 {
                    self.prev_poc_msb.wrapping_sub(max_lsb)
                } else {
                    self.prev_poc_msb
                };
                if h.ref_idc != 0 {
                    (self.prev_poc_msb, self.prev_poc_lsb) = (msb, lsb);
                }
                let top = msb.wrapping_add(lsb);
                Ok([top, top.wrapping_add(h.delta_pic_order_cnt_bottom)])
            }
            2 => {
                let offset = if h.idr {
                    0
                } else if self.prev_frame_num > h.frame_num as u32 {
                    self.prev_frame_num_offset.wrapping_add(max_frame_num)
                } else {
                    self.prev_frame_num_offset
                };
                (self.prev_frame_num, self.prev_frame_num_offset) = (h.frame_num as u32, offset);
                let poc = if h.idr { 0 } else { (2 * (offset.wrapping_add(h.frame_num as u32))) as i32 - (h.ref_idc == 0) as i32 };
                Ok([poc, poc])
            }
            _ => Err(String::from("picture order count type 1 is not supported")),
        }
    }

    /// A surface no reference is in: where the next picture is decoded.
    pub fn free_surface(&self) -> u8 {
        (0..SURFACES as u8).find(|s| self.refs.iter().all(|r| r.surface != *s)).unwrap_or(0)
    }

    fn add(&mut self, surface: u8, frame_num: u16, long_term: bool, poc: [i32; 2]) {
        // A stream may not hold more than its limit; one that does loses its oldest.
        while self.refs.len() >= MAX_REFS {
            self.refs.remove(0);
        }
        let entry = (0..MAX_REFS as u8).find(|e| self.refs.iter().all(|r| r.entry != *e)).unwrap_or(0);
        self.refs.push(Ref { surface, entry, frame_num, long_term, poc });
    }

    /// The decoded picture `h` started, in `surface` with order counts `poc`, takes its
    /// place among the references (8.2.5). Nothing happens for a picture that is not one.
    pub fn mark(&mut self, sps: &Sps, h: &SliceHeader, surface: u8, mut poc: [i32; 2]) {
        if h.ref_idc == 0 {
            return;
        }
        let max_frame_num = 1i32 << (sps.log2_max_frame_num_minus4 + 4);
        // PicNum of a short-term frame (8.2.4.1), as seen from this picture.
        let frame_num = h.frame_num;
        let pic_num = move |r: &Ref| if r.frame_num > frame_num { r.frame_num as i32 - max_frame_num } else { r.frame_num as i32 };
        match &h.marking {
            Marking::Idr { long_term } => {
                self.refs.clear();
                self.add(surface, if *long_term { 0 } else { h.frame_num }, *long_term, poc);
            }
            Marking::SlidingWindow => {
                if self.refs.len() >= (sps.max_num_ref_frames as usize).clamp(1, MAX_REFS) {
                    let oldest = self.refs.iter().enumerate().filter(|(_, r)| !r.long_term).min_by_key(|(_, r)| pic_num(r)).map(|(i, _)| i);
                    // Only long-term references left over the limit: the stream is broken; drop one.
                    self.refs.remove(oldest.unwrap_or(0));
                }
                self.add(surface, h.frame_num, false, poc);
            }
            Marking::Adaptive(ops) => {
                let (mut frame_num, mut long_term) = (h.frame_num, None);
                for op in ops {
                    match *op {
                        // Short-term picture no longer used.
                        (1, difference, _) => {
                            let x = frame_num as i32 - (difference as i32 + 1);
                            self.refs.retain(|r| r.long_term || pic_num(r) != x);
                        }
                        // Long-term picture no longer used.
                        (2, number, _) => self.refs.retain(|r| !r.long_term || r.frame_num as u32 != number),
                        // A short-term picture becomes long-term.
                        (3, difference, index) => {
                            let x = frame_num as i32 - (difference as i32 + 1);
                            self.refs.retain(|r| !r.long_term || r.frame_num as u32 != index);
                            if let Some(r) = self.refs.iter_mut().find(|r| !r.long_term && pic_num(r) == x) {
                                (r.long_term, r.frame_num) = (true, index as u16);
                            }
                        }
                        // The largest long-term index, plus 1.
                        (4, plus1, _) => self.refs.retain(|r| !r.long_term || (r.frame_num as u32) < plus1),
                        // All references dropped; the picture counts as the start of a sequence.
                        (5, _, _) => {
                            self.refs.clear();
                            let least = poc[0].min(poc[1]);
                            poc = [poc[0] - least, poc[1] - least];
                            frame_num = 0;
                            (self.prev_poc_msb, self.prev_poc_lsb) = (0, poc[0]);
                            (self.prev_frame_num, self.prev_frame_num_offset) = (0, 0);
                        }
                        // The picture itself is long-term.
                        (6, index, _) => {
                            self.refs.retain(|r| !r.long_term || r.frame_num as u32 != index);
                            long_term = Some(index as u16);
                        }
                        _ => {}
                    }
                }
                match long_term {
                    Some(index) => self.add(surface, index, true, poc),
                    None => self.add(surface, frame_num, false, poc),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sps(poc_type: u8, refs: u8) -> Sps {
        Sps { pic_order_cnt_type: poc_type, max_num_ref_frames: refs, frame_mbs_only: true, log2_max_pic_order_cnt_lsb_minus4: 0, ..Sps::default() }
    }

    fn slice(idr: bool, frame_num: u16, lsb: u16, marking: Marking) -> SliceHeader {
        SliceHeader { idr, ref_idc: 1, frame_num, pic_order_cnt_lsb: lsb, marking, ..SliceHeader::default() }
    }

    #[test]
    fn order_counts_wrap() {
        // Type 0 with 4 bits of lsb: 0, 2, ..., 14, 0 is 16.
        let (s, mut d) = (sps(0, 1), Dpb::default());
        let pocs: Vec<i32> = (0..10).map(|i| d.poc(&s, &slice(i == 0, i, (i * 2) % 16, Marking::SlidingWindow)).unwrap()[0]).collect();
        assert_eq!(pocs, [0, 2, 4, 6, 8, 10, 12, 14, 16, 18]);
        // Type 2: twice the frame number, which wraps at 16 too.
        let (s, mut d) = (sps(2, 1), Dpb::default());
        let pocs: Vec<i32> = (0..20).map(|i| d.poc(&s, &slice(i == 0, i % 16, 0, Marking::SlidingWindow)).unwrap()[0]).collect();
        assert_eq!(pocs[15..], [30, 32, 34, 36, 38]);
    }

    #[test]
    fn a_sliding_window_of_three() {
        let (s, mut d) = (sps(2, 3), Dpb::default());
        for i in 0..6u16 {
            let h = slice(i == 0, i, 0, if i == 0 { Marking::Idr { long_term: false } } else { Marking::SlidingWindow });
            let poc = d.poc(&s, &h).unwrap();
            let surface = d.free_surface();
            d.mark(&s, &h, surface, poc);
        }
        let mut held: Vec<(u16, u8, u8)> = d.refs.iter().map(|r| (r.frame_num, r.surface, r.entry)).collect();
        held.sort();
        // Frames 3, 4 and 5 are held; four surfaces went round, and the array's places are reused.
        assert_eq!(held, [(3, 3, 0), (4, 0, 1), (5, 1, 2)]);
        assert_eq!(d.free_surface(), 2);
    }

    #[test]
    fn marking_operations() {
        let (s, mut d) = (sps(2, 4), Dpb::default());
        let mut go = |d: &mut Dpb, h: SliceHeader| {
            let poc = d.poc(&s, &h).unwrap();
            let surface = d.free_surface();
            d.mark(&s, &h, surface, poc);
        };
        go(&mut d, slice(true, 0, 0, Marking::Idr { long_term: false }));
        go(&mut d, slice(false, 1, 0, Marking::SlidingWindow));
        // Frame 2 makes frame 0 long-term with index 0 and drops frame 1.
        go(&mut d, slice(false, 2, 0, Marking::Adaptive(alloc::vec![(3, 1, 0), (1, 0, 0)])));
        let held: Vec<(u16, bool)> = d.refs.iter().map(|r| (r.frame_num, r.long_term)).collect();
        assert_eq!(held, [(0, true), (2, false)]);
        // Frame 3 drops everything: it is the only reference, numbered 0.
        go(&mut d, slice(false, 3, 0, Marking::Adaptive(alloc::vec![(5, 0, 0)])));
        assert_eq!(d.refs.iter().map(|r| (r.frame_num, r.poc)).collect::<Vec<_>>(), [(0, [0, 0])]);
        // A picture that is not a reference changes nothing.
        let h = SliceHeader { ref_idc: 0, frame_num: 1, ..SliceHeader::default() };
        go(&mut d, h);
        assert_eq!(d.refs.len(), 1);
    }
}
