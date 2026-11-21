//! H.264 as a hardware decoder needs it read (docs/frigate-gpu.md, "GPU video decode"):
//! the NAL units of an Annex B stream, and the sequence, picture and slice headers. The
//! card decodes the slice data itself; the driver tells it the parameters that frame it.
//!
//! A stream comes from a camera: every length and index is checked and errors are text.
//! Clause numbers are those of ITU-T H.264 (08/2021).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub mod client;
pub mod dpb;
pub mod nvdec;
pub mod wire;

pub type Result<T> = core::result::Result<T, String>;

fn err<T>(s: &str) -> Result<T> {
    Err(String::from(s))
}

pub const NAL_SLICE: u8 = 1;
pub const NAL_IDR: u8 = 5;
pub const NAL_SPS: u8 = 7;
pub const NAL_PPS: u8 = 8;

/// One NAL unit of a stream: its header byte's fields and its bytes, header included.
#[derive(Clone, Copy, Debug)]
pub struct Nal<'a> {
    pub ref_idc: u8,
    pub kind: u8,
    pub bytes: &'a [u8],
    /// Where the unit's start code begins in the stream.
    pub offset: usize,
}

/// The NAL units of an Annex B byte stream (B.1: `00 00 01` start codes, any zero bytes
/// before them).
pub fn nal_units(stream: &[u8]) -> Vec<Nal<'_>> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= stream.len() {
        if stream[i] == 0 && stream[i + 1] == 0 && stream[i + 2] == 1 {
            starts.push(i);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    for (n, &at) in starts.iter().enumerate() {
        let mut end = starts.get(n + 1).copied().unwrap_or(stream.len());
        // Zero bytes before the next start code belong to it (or are trailing).
        while end > at + 3 && stream[end - 1] == 0 {
            end -= 1;
        }
        let bytes = &stream[at + 3..end];
        if let Some(&head) = bytes.first() {
            out.push(Nal { ref_idc: (head >> 5) & 3, kind: head & 31, bytes, offset: at });
        }
    }
    out
}

/// A NAL unit's payload with the emulation prevention bytes taken out (7.4.1: `00 00 03`).
pub fn rbsp(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal.iter().skip(1) {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

struct Bits<'a> {
    b: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Result<u32> {
        let Some(byte) = self.b.get(self.at / 8) else { return err("header ends early") };
        let v = (byte >> (7 - self.at % 8)) & 1;
        self.at += 1;
        Ok(v as u32)
    }

    fn u(&mut self, n: u32) -> Result<u32> {
        let mut v = 0;
        for _ in 0..n {
            v = v << 1 | self.bit()?;
        }
        Ok(v)
    }

    fn flag(&mut self) -> Result<bool> {
        Ok(self.bit()? == 1)
    }

    /// ue(v), 9.1.
    fn ue(&mut self) -> Result<u32> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return err("Exp-Golomb code too long");
            }
        }
        Ok(((1u64 << zeros) - 1 + self.u(zeros)? as u64) as u32)
    }

    fn ue_max(&mut self, max: u32, what: &str) -> Result<u32> {
        let v = self.ue()?;
        if v > max {
            return Err(alloc::format!("{what} is {v}, at most {max} allowed"));
        }
        Ok(v)
    }

    /// se(v), 9.1.1.
    fn se(&mut self) -> Result<i32> {
        let k = self.ue()? as i64;
        Ok(if k & 1 == 1 { (k + 1) / 2 } else { -(k / 2) } as i32)
    }

    /// Whether more data precedes the stop bit (7.2: more_rbsp_data).
    fn more(&self) -> bool {
        let Some(last) = self.b.iter().rposition(|&b| b != 0) else { return false };
        let stop = last * 8 + 7 - self.b[last].trailing_zeros() as usize;
        self.at < stop
    }
}

/// The flat default and the stream's own scaling lists (7.3.2.1.1.1), in the order they are
/// coded (zig-zag); `None` where the standard's fall-back rule applies.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScalingLists {
    pub lists4: [Option<[u8; 16]>; 6],
    pub lists8: [Option<[u8; 64]>; 2],
}

fn scaling_lists(r: &mut Bits, count: usize) -> Result<ScalingLists> {
    let mut out = ScalingLists::default();
    for i in 0..count {
        if !r.flag()? {
            continue;
        }
        let size = if i < 6 { 16 } else { 64 };
        let mut list = [0u8; 64];
        let (mut last, mut next) = (8i32, 8i32);
        let mut use_default = false;
        for (j, slot) in list.iter_mut().enumerate().take(size) {
            if next != 0 {
                let delta = r.se()?;
                if !(-128..=127).contains(&delta) {
                    return err("scaling list delta out of range");
                }
                next = (last + delta + 256) % 256;
                use_default = j == 0 && next == 0;
            }
            *slot = if next == 0 { last } else { next } as u8;
            last = *slot as i32;
        }
        if use_default {
            continue; // the default list of Table 7-2: the caller's fall-back
        }
        if i < 6 {
            out.lists4[i] = Some(list[..16].try_into().unwrap());
        } else if i < 8 {
            out.lists8[i - 6] = Some(list);
        }
    }
    Ok(out)
}

/// A sequence parameter set (7.3.2.1.1), without the VUI.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sps {
    pub profile_idc: u8,
    pub level_idc: u8,
    pub id: u8,
    pub chroma_format_idc: u8,
    pub bit_depth_luma: u8,
    pub bit_depth_chroma: u8,
    pub qpprime_y_zero_transform_bypass: bool,
    pub scaling: Option<ScalingLists>,
    pub log2_max_frame_num_minus4: u8,
    pub pic_order_cnt_type: u8,
    pub log2_max_pic_order_cnt_lsb_minus4: u8,
    pub delta_pic_order_always_zero: bool,
    pub offset_for_non_ref_pic: i32,
    pub offset_for_top_to_bottom_field: i32,
    pub offsets_for_ref_frame: Vec<i32>,
    pub max_num_ref_frames: u8,
    pub gaps_in_frame_num_allowed: bool,
    pub width_in_mbs: u16,
    pub height_in_map_units: u16,
    pub frame_mbs_only: bool,
    pub mb_adaptive_frame_field: bool,
    pub direct_8x8_inference: bool,
    /// Luma samples cut from the left, right, top and bottom of the decoded picture.
    pub crop: [u16; 4],
}

impl Sps {
    pub fn parse(nal: &[u8]) -> Result<Sps> {
        let data = rbsp(nal);
        let mut r = Bits { b: &data, at: 0 };
        let mut s = Sps { profile_idc: r.u(8)? as u8, chroma_format_idc: 1, bit_depth_luma: 8, bit_depth_chroma: 8, ..Sps::default() };
        r.u(8)?; // constraint flags
        s.level_idc = r.u(8)? as u8;
        s.id = r.ue_max(31, "seq_parameter_set_id")? as u8;
        if matches!(s.profile_idc, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) {
            s.chroma_format_idc = r.ue_max(3, "chroma_format_idc")? as u8;
            if s.chroma_format_idc == 3 && r.flag()? {
                return err("separate colour planes are not supported");
            }
            s.bit_depth_luma = 8 + r.ue_max(6, "bit_depth_luma_minus8")? as u8;
            s.bit_depth_chroma = 8 + r.ue_max(6, "bit_depth_chroma_minus8")? as u8;
            s.qpprime_y_zero_transform_bypass = r.flag()?;
            if r.flag()? {
                s.scaling = Some(scaling_lists(&mut r, if s.chroma_format_idc == 3 { 12 } else { 8 })?);
            }
        }
        s.log2_max_frame_num_minus4 = r.ue_max(12, "log2_max_frame_num_minus4")? as u8;
        s.pic_order_cnt_type = r.ue_max(2, "pic_order_cnt_type")? as u8;
        if s.pic_order_cnt_type == 0 {
            s.log2_max_pic_order_cnt_lsb_minus4 = r.ue_max(12, "log2_max_pic_order_cnt_lsb_minus4")? as u8;
        } else if s.pic_order_cnt_type == 1 {
            s.delta_pic_order_always_zero = r.flag()?;
            s.offset_for_non_ref_pic = r.se()?;
            s.offset_for_top_to_bottom_field = r.se()?;
            for _ in 0..r.ue_max(255, "num_ref_frames_in_pic_order_cnt_cycle")? {
                s.offsets_for_ref_frame.push(r.se()?);
            }
        }
        s.max_num_ref_frames = r.ue_max(16, "max_num_ref_frames")? as u8;
        s.gaps_in_frame_num_allowed = r.flag()?;
        s.width_in_mbs = r.ue_max(1023, "pic_width_in_mbs_minus1")? as u16 + 1;
        s.height_in_map_units = r.ue_max(1023, "pic_height_in_map_units_minus1")? as u16 + 1;
        s.frame_mbs_only = r.flag()?;
        if !s.frame_mbs_only {
            s.mb_adaptive_frame_field = r.flag()?;
        }
        s.direct_8x8_inference = r.flag()?;
        if r.flag()? {
            // Offsets are in chroma sample units (7.4.2.1.1): luma = units * the sub-sampling.
            let (ux, uy) = match s.chroma_format_idc {
                0 | 3 => (1, if s.frame_mbs_only { 1 } else { 2 }),
                1 => (2, if s.frame_mbs_only { 2 } else { 4 }),
                _ => (2, if s.frame_mbs_only { 1 } else { 2 }),
            };
            for (i, unit) in [ux, ux, uy, uy].into_iter().enumerate() {
                s.crop[i] = (r.ue_max(8191, "frame cropping offset")? * unit) as u16;
            }
        }
        Ok(s)
    }

    /// Macroblock rows of a frame.
    pub fn frame_height_in_mbs(&self) -> u16 {
        self.height_in_map_units * if self.frame_mbs_only { 1 } else { 2 }
    }

    /// The displayed picture in luma samples.
    pub fn size(&self) -> (u32, u32) {
        let (w, h) = (self.width_in_mbs as u32 * 16, self.frame_height_in_mbs() as u32 * 16);
        (w.saturating_sub((self.crop[0] + self.crop[1]) as u32), h.saturating_sub((self.crop[2] + self.crop[3]) as u32))
    }
}

/// A picture parameter set (7.3.2.2).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pps {
    pub id: u8,
    pub sps_id: u8,
    pub entropy_coding_mode: bool,
    pub bottom_field_pic_order_in_frame_present: bool,
    pub num_ref_idx_l0_default_active_minus1: u8,
    pub num_ref_idx_l1_default_active_minus1: u8,
    pub weighted_pred: bool,
    pub weighted_bipred_idc: u8,
    pub pic_init_qp_minus26: i8,
    pub chroma_qp_index_offset: i8,
    pub deblocking_filter_control_present: bool,
    pub constrained_intra_pred: bool,
    pub redundant_pic_cnt_present: bool,
    pub transform_8x8_mode: bool,
    pub scaling: Option<ScalingLists>,
    pub second_chroma_qp_index_offset: i8,
}

impl Pps {
    /// `chroma_format_idc` of the sequence it refers to decides how many scaling lists follow.
    pub fn parse(nal: &[u8], chroma_format_idc: u8) -> Result<Pps> {
        let data = rbsp(nal);
        let mut r = Bits { b: &data, at: 0 };
        let mut p = Pps { id: r.ue_max(255, "pic_parameter_set_id")? as u8, sps_id: r.ue_max(31, "seq_parameter_set_id")? as u8, ..Pps::default() };
        p.entropy_coding_mode = r.flag()?;
        p.bottom_field_pic_order_in_frame_present = r.flag()?;
        if r.ue()? != 0 {
            return err("slice groups (FMO) are not supported");
        }
        p.num_ref_idx_l0_default_active_minus1 = r.ue_max(31, "num_ref_idx_l0_default_active_minus1")? as u8;
        p.num_ref_idx_l1_default_active_minus1 = r.ue_max(31, "num_ref_idx_l1_default_active_minus1")? as u8;
        p.weighted_pred = r.flag()?;
        p.weighted_bipred_idc = r.u(2)? as u8;
        let qp = |v: i32, low: i32, high: i32, what: &str| if (low..=high).contains(&v) { Ok(v as i8) } else { Err(alloc::format!("{what} is {v}")) };
        p.pic_init_qp_minus26 = qp(r.se()?, -62, 25, "pic_init_qp_minus26")?;
        r.se()?; // pic_init_qs_minus26
        p.chroma_qp_index_offset = qp(r.se()?, -12, 12, "chroma_qp_index_offset")?;
        p.deblocking_filter_control_present = r.flag()?;
        p.constrained_intra_pred = r.flag()?;
        p.redundant_pic_cnt_present = r.flag()?;
        p.second_chroma_qp_index_offset = p.chroma_qp_index_offset;
        if r.more() {
            p.transform_8x8_mode = r.flag()?;
            if r.flag()? {
                let eights = if !p.transform_8x8_mode { 0 } else if chroma_format_idc == 3 { 6 } else { 2 };
                p.scaling = Some(scaling_lists(&mut r, 6 + eights)?);
            }
            p.second_chroma_qp_index_offset = qp(r.se()?, -12, 12, "second_chroma_qp_index_offset")?;
        }
        Ok(p)
    }
}

/// How a reference picture takes its place among the others (7.3.3.3).
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Marking {
    /// An IDR picture: the only reference from here on.
    Idr { long_term: bool },
    /// The oldest short-term reference makes room.
    #[default]
    SlidingWindow,
    /// `memory_management_control_operation`s: (operation, its first value, its second).
    Adaptive(Vec<(u8, u32, u32)>),
}

/// A slice header (7.3.3) as far as the reference marking: what identifies the picture,
/// orders it and says which pictures stay references.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SliceHeader {
    /// `nal_ref_idc` of the NAL unit: not 0 for a picture others may refer to.
    pub ref_idc: u8,
    pub idr: bool,
    pub first_mb_in_slice: u32,
    /// 0 P, 1 B, 2 I, 3 SP, 4 SI.
    pub slice_type: u8,
    pub pps_id: u8,
    pub frame_num: u16,
    pub field_pic: bool,
    pub bottom_field: bool,
    pub idr_pic_id: u16,
    pub pic_order_cnt_lsb: u16,
    pub delta_pic_order_cnt_bottom: i32,
    pub delta_pic_order_cnt: [i32; 2],
    pub marking: Marking,
}

/// Whether a slice NAL unit starts a picture: `first_mb_in_slice` is 0, coded as one set bit.
pub fn starts_picture(nal: &[u8]) -> bool {
    nal.len() > 1 && nal[1] & 0x80 != 0
}

/// The picture parameter set a slice NAL unit names.
pub fn slice_pps_id(nal: &[u8]) -> Result<u8> {
    let data = rbsp(&nal[..nal.len().min(16)]);
    let mut r = Bits { b: &data, at: 0 };
    r.ue()?;
    r.ue()?;
    Ok(r.ue_max(255, "pic_parameter_set_id")? as u8)
}

/// An Annex B stream cut into access units: each is the byte range of one picture's NAL
/// units with whatever precedes its first slice (parameter sets, delimiters, SEI). The
/// last range may be a picture still arriving.
pub fn access_units(stream: &[u8]) -> Vec<core::ops::Range<usize>> {
    let units = nal_units(stream);
    let (mut out, mut start, mut has_slice) = (Vec::new(), None, false);
    for n in &units {
        let slice = n.kind == NAL_SLICE || n.kind == NAL_IDR;
        // A new unit starts at a slice that starts a picture, or at the first NAL unit
        // that is not a slice once the picture has slices.
        if has_slice && (!slice || starts_picture(n.bytes)) {
            out.push(start.take().unwrap_or(0)..n.offset);
            has_slice = false;
        }
        if start.is_none() {
            start = Some(n.offset);
        }
        has_slice |= slice;
    }
    if let Some(s) = start {
        out.push(s..stream.len());
    }
    out
}

impl SliceHeader {
    pub fn parse(nal: &[u8], sps: &Sps, pps: &Pps) -> Result<SliceHeader> {
        // The fields wanted are in the first bytes; the slice data that follows is not unescaped.
        // (A header is short unless it carries weight tables for many references.)
        let data = rbsp(&nal[..nal.len().min(1024)]);
        let mut r = Bits { b: &data, at: 0 };
        let mut h = SliceHeader { ref_idc: nal[0] >> 5 & 3, idr: nal[0] & 31 == NAL_IDR, ..SliceHeader::default() };
        h.first_mb_in_slice = r.ue()?;
        h.slice_type = (r.ue_max(9, "slice_type")? % 5) as u8;
        h.pps_id = r.ue_max(255, "pic_parameter_set_id")? as u8;
        if h.pps_id != pps.id {
            return err("the slice names another picture parameter set");
        }
        h.frame_num = r.u(sps.log2_max_frame_num_minus4 as u32 + 4)? as u16;
        if !sps.frame_mbs_only {
            h.field_pic = r.flag()?;
            if h.field_pic {
                h.bottom_field = r.flag()?;
            }
        }
        if nal[0] & 31 == NAL_IDR {
            h.idr_pic_id = r.ue_max(65535, "idr_pic_id")? as u16;
        }
        if sps.pic_order_cnt_type == 0 {
            h.pic_order_cnt_lsb = r.u(sps.log2_max_pic_order_cnt_lsb_minus4 as u32 + 4)? as u16;
            if pps.bottom_field_pic_order_in_frame_present && !h.field_pic {
                h.delta_pic_order_cnt_bottom = r.se()?;
            }
        } else if sps.pic_order_cnt_type == 1 && !sps.delta_pic_order_always_zero {
            h.delta_pic_order_cnt[0] = r.se()?;
            if pps.bottom_field_pic_order_in_frame_present && !h.field_pic {
                h.delta_pic_order_cnt[1] = r.se()?;
            }
        }
        if pps.redundant_pic_cnt_present {
            r.ue()?;
        }
        let (p, b) = (h.slice_type == 0 || h.slice_type == 3, h.slice_type == 1);
        if b {
            r.flag()?; // direct_spatial_mv_pred_flag
        }
        let mut active = [pps.num_ref_idx_l0_default_active_minus1 as u32, pps.num_ref_idx_l1_default_active_minus1 as u32];
        if (p || b) && r.flag()? {
            active[0] = r.ue_max(31, "num_ref_idx_l0_active_minus1")?;
            if b {
                active[1] = r.ue_max(31, "num_ref_idx_l1_active_minus1")?;
            }
        }
        // ref_pic_list_modification (7.3.3.1): the card applies it; here it is stepped over.
        for list in 0..2 {
            if (list == 0 && (p || b) || list == 1 && b) && r.flag()? {
                loop {
                    match r.ue_max(3, "modification_of_pic_nums_idc")? {
                        3 => break,
                        _ => r.ue()?,
                    };
                }
            }
        }
        // pred_weight_table (7.3.3.2), stepped over likewise.
        if pps.weighted_pred && p || pps.weighted_bipred_idc == 1 && b {
            r.ue()?;
            if sps.chroma_format_idc != 0 {
                r.ue()?;
            }
            for list in 0..if b { 2 } else { 1 } {
                for _ in 0..=active[list] {
                    if r.flag()? {
                        r.se()?;
                        r.se()?;
                    }
                    if sps.chroma_format_idc != 0 && r.flag()? {
                        for _ in 0..4 {
                            r.se()?;
                        }
                    }
                }
            }
        }
        if h.ref_idc != 0 {
            if h.idr {
                r.flag()?; // no_output_of_prior_pics_flag
                h.marking = Marking::Idr { long_term: r.flag()? };
            } else if r.flag()? {
                let mut ops = Vec::new();
                loop {
                    let op = r.ue_max(6, "memory_management_control_operation")? as u8;
                    if op == 0 {
                        break;
                    }
                    if ops.len() == 64 {
                        return err("too many memory management operations");
                    }
                    let first = if op == 5 { 0 } else { r.ue()? };
                    let second = if op == 3 { r.ue()? } else { 0 };
                    ops.push((op, first, second));
                }
                h.marking = Marking::Adaptive(ops);
            }
        }
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    // x264's headers for a 640x480 High-profile intra frame; the expected values are
    // FFmpeg's (`-bsf:v trace_headers`).
    const SPS: &str = "6764101eacb81407b7fe00120020dc0808150000030001000003003204";
    const PPS: &str = "68ee0f2c8b";
    const IDR: &str = "65888413fff0691ac416e9";

    #[test]
    fn headers_as_ffmpeg_reads_them() {
        let sps = Sps::parse(&hex(SPS)).unwrap();
        assert_eq!((sps.profile_idc, sps.level_idc, sps.id, sps.chroma_format_idc), (100, 30, 0, 1));
        assert_eq!((sps.bit_depth_luma, sps.bit_depth_chroma, sps.scaling.is_none()), (8, 8, true));
        assert_eq!((sps.log2_max_frame_num_minus4, sps.pic_order_cnt_type, sps.max_num_ref_frames), (0, 2, 0));
        assert_eq!((sps.width_in_mbs, sps.height_in_map_units, sps.frame_mbs_only, sps.direct_8x8_inference), (40, 30, true, true));
        assert_eq!((sps.size(), sps.crop), ((640, 480), [0; 4]));
        let pps = Pps::parse(&hex(PPS), sps.chroma_format_idc).unwrap();
        assert_eq!((pps.id, pps.sps_id, pps.entropy_coding_mode, pps.bottom_field_pic_order_in_frame_present), (0, 0, true, false));
        assert_eq!((pps.num_ref_idx_l0_default_active_minus1, pps.weighted_pred, pps.weighted_bipred_idc), (0, false, 0));
        assert_eq!((pps.pic_init_qp_minus26, pps.chroma_qp_index_offset, pps.second_chroma_qp_index_offset), (-3, -2, -2));
        assert_eq!((pps.deblocking_filter_control_present, pps.constrained_intra_pred, pps.redundant_pic_cnt_present, pps.transform_8x8_mode), (true, false, false, true));
        let slice = SliceHeader::parse(&hex(IDR), &sps, &pps).unwrap();
        assert_eq!((slice.first_mb_in_slice, slice.slice_type, slice.pps_id, slice.frame_num, slice.idr_pic_id), (0, 2, 0, 0, 0));
    }

    #[test]
    fn units_of_a_stream() {
        let mut stream = vec![0, 0, 0, 1];
        stream.extend(hex(SPS));
        stream.extend([0, 0, 1]);
        stream.extend(hex(PPS));
        stream.extend([0, 0, 0, 1]);
        stream.extend(hex(IDR));
        let units = nal_units(&stream);
        assert_eq!(units.iter().map(|n| (n.kind, n.ref_idc, n.bytes.len())).collect::<Vec<_>>(), [(7, 3, 29), (8, 3, 5), (5, 3, 11)]);
        assert_eq!(units[1].offset, 4 + 29);
        // 00 00 03 inside a unit is an escape, not data.
        assert_eq!(rbsp(&[0x67, 1, 0, 0, 3, 1, 0, 0, 3, 0]), [1, 0, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn damaged_headers_are_refused() {
        let (sps, pps) = (hex(SPS), hex(PPS));
        for end in 1..sps.len() {
            let _ = Sps::parse(&sps[..end]);
        }
        for at in 0..sps.len() {
            for flip in [1u8, 0x80, 0xFF] {
                let mut bad = sps.clone();
                bad[at] ^= flip;
                if let Ok(s) = Sps::parse(&bad) {
                    assert!(s.width_in_mbs <= 1024 && s.height_in_map_units <= 1024 && s.max_num_ref_frames <= 16);
                    let _ = Pps::parse(&pps, s.chroma_format_idc).and_then(|p| SliceHeader::parse(&hex(IDR), &s, &p));
                }
            }
        }
        assert!(Sps::parse(&[0x67]).is_err());
        assert!(Pps::parse(&[0x68], 1).is_err());
    }
}
