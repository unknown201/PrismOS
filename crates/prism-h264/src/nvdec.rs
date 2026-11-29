//! What NVIDIA's video decoder is told about an H.264 picture: `nvdec_h264_pic_s` of
//! open-gpu-doc's `classes/video/nvdec_drv.h`, and the buffer sizes its work areas need.
//!
//! The structure is written field by field at the offsets the C declaration gives on a
//! little-endian machine (bit fields from the least significant bit). Its first member,
//! `nvdec_pass2_otf_s`, is 52 bytes (three arrays of four words and a word of flags; the
//! header's "0x10 bytes" comment is stale), which makes the whole 0x2FC bytes.

use alloc::string::String;
use alloc::vec::Vec;

use crate::dpb::Ref;
use crate::{Pps, Result, SliceHeader, Sps};

pub const PIC_SETUP_BYTES: usize = 0x2FC;

// Offsets of nvdec_h264_pic_s.
pub const STREAM_LEN: usize = 0x48;
pub const SLICE_COUNT: usize = 0x4C;
pub const MBHIST_BUFFER_SIZE: usize = 0x50;
const LOG2_MAX_POC_LSB_MINUS4: usize = 0x58;
const DELTA_PIC_ORDER_ALWAYS_ZERO: usize = 0x5C;
pub const FRAME_MBS_ONLY: usize = 0x60;
pub const PIC_WIDTH_IN_MBS: usize = 0x64;
pub const FRAME_HEIGHT_IN_MBS: usize = 0x68;
pub const SURFACE_FORMAT: usize = 0x6C;
/// tileFormat 1, gob_height 0: the surface in blocks (see `Plane`). With tileFormat 0 this
/// card's decoder lost a quarter of the picture (rows 2 and 3 of every four, 2026-11-15).
pub const SURFACE_BLOCKS: u32 = 1;
const ENTROPY_CODING_MODE: usize = 0x70;
const PIC_ORDER_PRESENT: usize = 0x74;
const NUM_REF_IDX_L0: usize = 0x78;
const NUM_REF_IDX_L1: usize = 0x7C;
const DEBLOCKING_CONTROL_PRESENT: usize = 0x80;
const REDUNDANT_PIC_CNT_PRESENT: usize = 0x84;
const TRANSFORM_8X8_MODE: usize = 0x88;
pub const PITCH_LUMA: usize = 0x8C;
pub const PITCH_CHROMA: usize = 0x90;
pub const HIST_BUFFER_SIZE: usize = 0xAC;
pub const FLAGS_A: usize = 0xB0;
pub const FLAGS_B: usize = 0xB4;
const CURR_FIELD_ORDER_CNT: usize = 0xB8;
pub const DPB: usize = 0xC0;
const WEIGHT_SCALE: usize = 0x1C0;
const WEIGHT_SCALE_8X8: usize = 0x220;
const FLAGS_C: usize = 0x2D0;

/// The work areas of one H.264 stream on the card, in bytes (the sizes NVIDIA's own
/// clients use, as FFmpeg's nvtegra decoder has them).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sizes {
    /// Co-located motion data: one area per picture that can be held.
    pub coloc_per_picture: u64,
    pub mbhist: u64,
    pub history: u64,
}

pub fn sizes(sps: &Sps) -> Sizes {
    sizes_in_mbs(sps.width_in_mbs as u32, sps.frame_height_in_mbs() as u32)
}

/// `sizes` for a picture of `w` by `h` macroblocks (gpud sizes a session from the size it
/// checked, not from a stream's parameter sets).
pub fn sizes_in_mbs(w: u32, h: u32) -> Sizes {
    let (w, h) = (w as u64, h as u64);
    let align = |v: u64, a: u64| v.div_ceil(a) * a;
    Sizes { coloc_per_picture: align(align(h, 2) * (w * 64) - 63, 0x100), mbhist: align(w * 104, 0x100), history: align(w * 0x200 + 0x1100, 0x200) }
}

/// One plane of a decoded surface (luma, or the interleaved chroma of NV12) as the engine
/// lays it out: blocks of 64 bytes by 16 rows, left to right then down, each of two
/// 64-by-8 halves, and in a half the 16-byte runs in the order below (worked out from a
/// decoded picture on the RTX 2060, 2026-11-15; it is what NVIDIA calls block linear).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Plane {
    /// Bytes per row of the picture (for chroma: both components).
    pub width: usize,
    pub rows: usize,
}

impl Plane {
    pub const BLOCK_WIDTH: usize = 64;
    pub const BLOCK_ROWS: usize = 16;

    /// The pitch to give the engine: whole blocks.
    pub fn pitch(self) -> usize {
        self.width.div_ceil(Self::BLOCK_WIDTH) * Self::BLOCK_WIDTH
    }

    /// Bytes the plane takes on the surface.
    pub fn bytes(self) -> usize {
        self.pitch() * self.rows.div_ceil(Self::BLOCK_ROWS) * Self::BLOCK_ROWS
    }

    /// Where the 16 bytes from column `x` (a multiple of 16) of row `y` are.
    pub fn offset(self, x: usize, y: usize) -> usize {
        let block = y / 16 * (self.pitch() / 64) + x / 64;
        block * 1024 + (y % 16 / 8) * 512 + (x % 64 / 32) * 256 + (y % 8 / 4) * 128 + (x % 32 / 16) * 64 + (y % 4) * 16
    }

    /// Where byte `x` of row `y` is, as the sum of a part for the column and a part for
    /// the row: tables of both make reading many samples cheap.
    pub fn tables(self) -> (Vec<u32>, Vec<u32>) {
        let column = |x: usize| (x / 64 * 1024 + (x % 64 / 32) * 256 + (x % 32 / 16) * 64 + x % 16) as u32;
        let row = |y: usize| (y / 16 * (self.pitch() / 64) * 1024 + (y % 16 / 8) * 512 + (y % 8 / 4) * 128 + (y % 4) * 16) as u32;
        ((0..self.width).map(column).collect(), (0..self.rows).map(row).collect())
    }

    /// The window of `size` samples at `corner` (samples of `step` bytes: 1 for luma, 2 for
    /// the interleaved chroma, of which `component` is taken), scaled to `out_size` into
    /// `out`, row by row. Each output sample is the mean of up to four samples spread over
    /// the part of the window it covers; a window of the output's size is copied.
    pub fn scale(self, surface: &[u8], step: usize, component: usize, corner: (usize, usize), size: (usize, usize), out_size: (usize, usize), out: &mut [u8]) {
        let (columns, rows) = self.tables();
        let ((left, top), (w, h), (ow, oh)) = (corner, size, out_size);
        if w == 0 || h == 0 || ow == 0 || oh == 0 || (left + w) * step > self.width || top + h > self.rows || out.len() < ow * oh {
            return;
        }
        // The two source positions an output position reads, in each direction: at a
        // quarter and at three quarters of what it covers (the same one when that is
        // less than two samples).
        let taps = |o: usize, n: usize, on: usize| {
            let (a, b) = (o * n / on, ((o + 1) * n / on).max(o * n / on + 1));
            let span = b - a;
            if span < 2 { (a, a) } else { (a + span / 4, a + span * 3 / 4) }
        };
        let xs: Vec<(u32, u32)> = (0..ow)
            .map(|x| {
                let (a, b) = taps(x, w, ow);
                (columns[(left + a) * step + component], columns[(left + b) * step + component])
            })
            .collect();
        for (y, line) in out.chunks_exact_mut(ow).take(oh).enumerate() {
            let (a, b) = taps(y, h, oh);
            let (ra, rb) = (rows[top + a] as usize, rows[top + b] as usize);
            for (o, &(xa, xb)) in line.iter_mut().zip(&xs) {
                let (xa, xb) = (xa as usize, xb as usize);
                let sum = surface[ra + xa] as u32 + surface[ra + xb] as u32 + surface[rb + xa] as u32 + surface[rb + xb] as u32;
                *o = ((sum + 2) / 4) as u8;
            }
        }
    }

    /// The plane row by row into `out` (`width * rows` bytes).
    pub fn read(self, surface: &[u8], out: &mut [u8]) {
        self.read_window(surface, 0, 0, self.width, out)
    }

    /// The window `width` bytes wide whose corner is `left` bytes in and `top` rows down,
    /// row by row into `out` (whole rows of it; the displayed part of a coded picture).
    pub fn read_window(self, surface: &[u8], left: usize, top: usize, width: usize, out: &mut [u8]) {
        if width == 0 || left + width > self.width {
            return;
        }
        for (y, row) in out.chunks_exact_mut(width).take(self.rows.saturating_sub(top)).enumerate() {
            let mut x = left;
            while x < left + width {
                let end = (x / 16 * 16 + 16).min(left + width);
                let at = self.offset(x / 16 * 16, y + top) + x % 16;
                row[x - left..end - left].copy_from_slice(&surface[at..at + end - x]);
                x = end;
            }
        }
    }
}

/// What the stream does not say about the picture to decode.
#[derive(Clone, Copy, Debug)]
pub struct Picture {
    /// Bytes of slice data handed over, the 16-byte end sequence included.
    pub stream_len: u32,
    pub slice_count: u32,
    pub pitch_luma: u32,
    pub pitch_chroma: u32,
    /// The surface (and co-located area) this picture decodes into.
    pub index: u8,
    /// `nal_ref_idc != 0`: later pictures may refer to this one.
    pub reference: bool,
    /// Top and bottom field order counts (8.2.1).
    pub field_order_cnt: [i32; 2],
}

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// `nvdec_h264_pic_s` for a frame picture that may refer to the frames in `refs`.
pub fn h264_pic_setup(sps: &Sps, pps: &Pps, slice: &SliceHeader, pic: &Picture, refs: &[Ref]) -> Result<Vec<u8>> {
    if sps.scaling.is_some() || pps.scaling.is_some() {
        return Err(String::from("scaling lists in the stream are not supported yet"));
    }
    if slice.field_pic || !sps.frame_mbs_only {
        return Err(String::from("interlaced streams are not supported yet"));
    }
    if sps.chroma_format_idc != 1 || sps.bit_depth_luma != 8 || sps.bit_depth_chroma != 8 {
        return Err(String::from("only 8-bit 4:2:0 is supported"));
    }
    if pic.index > 16 {
        return Err(String::from("picture index out of range"));
    }
    let size = sizes(sps);
    let mut b = alloc::vec![0u8; PIC_SETUP_BYTES];
    put(&mut b, STREAM_LEN, pic.stream_len);
    put(&mut b, SLICE_COUNT, pic.slice_count);
    put(&mut b, MBHIST_BUFFER_SIZE, size.mbhist as u32);
    put(&mut b, LOG2_MAX_POC_LSB_MINUS4, sps.log2_max_pic_order_cnt_lsb_minus4 as u32);
    put(&mut b, DELTA_PIC_ORDER_ALWAYS_ZERO, sps.delta_pic_order_always_zero as u32);
    put(&mut b, FRAME_MBS_ONLY, sps.frame_mbs_only as u32);
    put(&mut b, PIC_WIDTH_IN_MBS, sps.width_in_mbs as u32);
    put(&mut b, FRAME_HEIGHT_IN_MBS, sps.frame_height_in_mbs() as u32);
    put(&mut b, ENTROPY_CODING_MODE, pps.entropy_coding_mode as u32);
    put(&mut b, PIC_ORDER_PRESENT, pps.bottom_field_pic_order_in_frame_present as u32);
    put(&mut b, NUM_REF_IDX_L0, pps.num_ref_idx_l0_default_active_minus1 as u32);
    put(&mut b, NUM_REF_IDX_L1, pps.num_ref_idx_l1_default_active_minus1 as u32);
    put(&mut b, DEBLOCKING_CONTROL_PRESENT, pps.deblocking_filter_control_present as u32);
    put(&mut b, REDUNDANT_PIC_CNT_PRESENT, pps.redundant_pic_cnt_present as u32);
    put(&mut b, TRANSFORM_8X8_MODE, pps.transform_8x8_mode as u32);
    put(&mut b, SURFACE_FORMAT, SURFACE_BLOCKS);
    put(&mut b, PITCH_LUMA, pic.pitch_luma);
    put(&mut b, PITCH_CHROMA, pic.pitch_chroma);
    put(&mut b, HIST_BUFFER_SIZE, (size.history / 256) as u32);
    // MbaffFrameFlag:1 direct_8x8_inference:1 weighted_pred:1 constrained_intra_pred:1
    // ref_pic:1 field_pic:1 bottom_field:1 second_field:1 log2_max_frame_num_minus4:4
    // chroma_format_idc:2 pic_order_cnt_type:2 pic_init_qp_minus26:6 (signed)
    // chroma_qp_index_offset:5 (signed) second_chroma_qp_index_offset:5 (signed).
    let six = |v: i8| (v as u32) & 0x3F;
    let five = |v: i8| (v as u32) & 0x1F;
    let a = (sps.direct_8x8_inference as u32) << 1
        | (pps.weighted_pred as u32) << 2
        | (pps.constrained_intra_pred as u32) << 3
        | (pic.reference as u32) << 4
        | (sps.log2_max_frame_num_minus4 as u32) << 8
        | (sps.chroma_format_idc as u32) << 12
        | (sps.pic_order_cnt_type as u32) << 14
        | six(pps.pic_init_qp_minus26) << 16
        | five(pps.chroma_qp_index_offset) << 22
        | five(pps.second_chroma_qp_index_offset) << 27;
    put(&mut b, FLAGS_A, a);
    // weighted_bipred_idc:2 CurrPicIdx:7 CurrColIdx:5 frame_num:16 frame_surfaces:1
    // output_memory_layout:1 (0 = NV12).
    let flags_b = pps.weighted_bipred_idc as u32 | (pic.index as u32) << 2 | (pic.index as u32) << 9 | (slice.frame_num as u32) << 14;
    put(&mut b, FLAGS_B, flags_b);
    put(&mut b, CURR_FIELD_ORDER_CNT, pic.field_order_cnt[0] as u32);
    put(&mut b, CURR_FIELD_ORDER_CNT + 4, pic.field_order_cnt[1] as u32);
    for r in refs {
        if r.entry as usize >= crate::dpb::MAX_REFS || r.surface as usize >= crate::dpb::SURFACES {
            return Err(String::from("reference out of range"));
        }
        // index:7 col_idx:5 state:2 (both fields) is_long_term:1 not_existing:1 is_field:1
        // top_field_marking:4 bottom_field_marking:4 (1 short-term, 2 long-term), then the
        // two field order counts and FrameIdx.
        let marking = if r.long_term { 2 } else { 1 };
        let at = DPB + r.entry as usize * 16;
        put(&mut b, at, r.surface as u32 | (r.surface as u32) << 7 | 3 << 12 | (r.long_term as u32) << 14 | marking << 17 | marking << 21);
        put(&mut b, at + 4, r.poc[0] as u32);
        put(&mut b, at + 8, r.poc[1] as u32);
        put(&mut b, at + 12, r.frame_num as u32);
    }
    // No scaling lists in the stream: Flat_4x4_16 and Flat_8x8_16 (7.4.2.1.1.1).
    b[WEIGHT_SCALE..WEIGHT_SCALE + 96].fill(16);
    b[WEIGHT_SCALE_8X8..WEIGHT_SCALE_8X8 + 128].fill(16);
    // lossless_ipred8x8_filter_enable:1 qpprime_y_zero_transform_bypass_flag:1.
    put(&mut b, FLAGS_C, 1 | (sps.qpprime_y_zero_transform_bypass as u32) << 1);
    Ok(b)
}

/// The bytes the card is handed for one picture: each slice NAL unit behind a `00 00 01`
/// start code, then the end sequence; with them the offset of each slice and, last, of
/// the end.
pub fn slice_data(slices: &[&[u8]]) -> (Vec<u8>, Vec<u32>) {
    const END: [u8; 16] = [0, 0, 1, 0x0b, 0, 0, 0, 0, 0, 0, 1, 0x0b, 0, 0, 0, 0];
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(slices.len() + 1);
    for s in slices {
        offsets.push(data.len() as u32);
        data.extend_from_slice(&[0, 0, 1]);
        data.extend_from_slice(s);
    }
    offsets.push(data.len() as u32);
    data.extend_from_slice(&END);
    (data, offsets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plane_is_read_out_of_its_blocks() {
        // Where the RTX 2060 put these runs of a 640-wide picture (2026-11-15).
        let p = Plane { width: 640, rows: 480 };
        for ((y, x), at) in [((0, 0), 0), ((1, 0), 16), ((3, 0), 48), ((0, 16), 64), ((4, 0), 128), ((0, 32), 256), ((8, 0), 512), ((15, 0), 688), ((0, 64), 1024), ((0, 624), 9536), ((16, 0), 10240), ((479, 624), 307184)] {
            assert_eq!(p.offset(x, y), at, "row {y} column {x}");
        }
        assert_eq!((p.pitch(), p.bytes()), (640, 307200));
        // A width that is not whole blocks: every byte of the picture comes from its own place.
        let p = Plane { width: 100, rows: 20 };
        assert_eq!((p.pitch(), p.bytes()), (128, 128 * 32));
        let mut surface = alloc::vec![0u8; p.bytes()];
        for y in 0..20 {
            for x in 0..100 {
                let at = p.offset(x / 16 * 16, y) + x % 16;
                assert_eq!(surface[at], 0);
                surface[at] = (y * 7 + x) as u8 | 1;
            }
        }
        let mut out = alloc::vec![0u8; 2000];
        p.read(&surface, &mut out);
        assert!((0..2000).all(|i| out[i] == (i / 100 * 7 + i % 100) as u8 | 1));
        // Scaled to its own size it is a copy; to half, each sample the mean of four.
        let mut same = alloc::vec![0u8; 2000];
        p.scale(&surface, 1, 0, (0, 0), (100, 20), (100, 20), &mut same);
        assert_eq!(same, out);
        let mut half = alloc::vec![0u8; 500];
        p.scale(&surface, 1, 0, (0, 0), (100, 20), (50, 10), &mut half);
        let mean = |x: usize, y: usize| (out[y * 100 + x] as u32 + out[y * 100 + x + 1] as u32 + out[(y + 1) * 100 + x] as u32 + out[(y + 1) * 100 + x + 1] as u32 + 2) / 4;
        assert!((0..500).all(|i| half[i] as u32 == mean(i % 50 * 2, i / 50 * 2)));
        // One of two interleaved components, from a window.
        let mut second = alloc::vec![0u8; 40 * 10];
        p.scale(&surface, 2, 1, (5, 4), (40, 10), (40, 10), &mut second);
        assert!((0..400).all(|i| second[i] == out[(i / 40 + 4) * 100 + (i % 40 + 5) * 2 + 1]));
        // The 70 bytes from column 6 of rows 3 to 12.
        let mut window = alloc::vec![0u8; 700];
        p.read_window(&surface, 6, 3, 70, &mut window);
        assert!((0..700).all(|i| window[i] == ((i / 70 + 3) * 7 + i % 70 + 6) as u8 | 1));
    }

    #[test]
    fn the_picture_setup_of_an_intra_frame() {
        let hex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<u8>>();
        let sps = Sps::parse(&hex("6764101eacb81407b7fe00120020dc0808150000030001000003003204")).unwrap();
        let pps = Pps::parse(&hex("68ee0f2c8b"), 1).unwrap();
        let slice = SliceHeader::parse(&hex("65888413fff0691ac416e9"), &sps, &pps).unwrap();
        let pic = Picture { stream_len: 1000, slice_count: 1, pitch_luma: 640, pitch_chroma: 640, index: 0, reference: true, field_order_cnt: [0, 0] };
        let b = h264_pic_setup(&sps, &pps, &slice, &pic, &[]).unwrap();
        let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        assert_eq!(b.len(), 0x2FC);
        assert_eq!((word(STREAM_LEN), word(SLICE_COUNT), word(PIC_WIDTH_IN_MBS), word(FRAME_HEIGHT_IN_MBS)), (1000, 1, 40, 30));
        assert_eq!((word(ENTROPY_CODING_MODE), word(TRANSFORM_8X8_MODE), word(DEBLOCKING_CONTROL_PRESENT), word(FRAME_MBS_ONLY)), (1, 1, 1, 1));
        // direct_8x8 (bit 1), ref_pic (bit 4), chroma 4:2:0 (1 << 12), POC type 2 (2 << 14),
        // QP -3 in six bits, the two chroma offsets -2 in five bits each.
        assert_eq!(word(FLAGS_A), 0b10 | 1 << 4 | 1 << 12 | 2 << 14 | 0x3D << 16 | 0x1E << 22 | 0x1E << 27);
        assert_eq!(word(FLAGS_B), 0);
        assert_eq!((b[WEIGHT_SCALE], b[WEIGHT_SCALE_8X8 + 127], b[WEIGHT_SCALE_8X8 + 128], word(FLAGS_C)), (16, 16, 0, 1));
        // 640x480: 40 x 30 macroblocks.
        assert_eq!(sizes(&sps), Sizes { coloc_per_picture: 0x12C00, mbhist: 0x1100, history: 0x6200 });
        assert_eq!((word(MBHIST_BUFFER_SIZE), word(HIST_BUFFER_SIZE)), (0x1100, 0x62));
        // Picture 3 of a stream: both indices and the frame number.
        // Picture 3 refers to frame 4 in surface 2 (place 1 of the array) and to a long-term frame.
        let refs = [Ref { surface: 2, entry: 1, frame_num: 4, long_term: false, poc: [8, 8] }, Ref { surface: 0, entry: 0, frame_num: 1, long_term: true, poc: [-2, 0] }];
        let later = h264_pic_setup(&sps, &pps, &SliceHeader { frame_num: 5, ..slice.clone() }, &Picture { index: 3, ..pic }, &refs).unwrap();
        let word = |at: usize| u32::from_le_bytes(later[at..at + 4].try_into().unwrap());
        assert_eq!(word(FLAGS_B), 3 << 2 | 3 << 9 | 5 << 14);
        assert_eq!([word(DPB + 16), word(DPB + 20), word(DPB + 24), word(DPB + 28)], [2 | 2 << 7 | 3 << 12 | 1 << 17 | 1 << 21, 8, 8, 4]);
        assert_eq!([word(DPB), word(DPB + 4), word(DPB + 8), word(DPB + 12)], [3 << 12 | 1 << 14 | 2 << 17 | 2 << 21, -2i32 as u32, 0, 1]);
        assert_eq!(word(DPB + 32), 0);
    }

    #[test]
    fn slices_behind_start_codes() {
        let (data, offsets) = slice_data(&[&[0x65, 1, 2], &[0x65, 3]]);
        assert_eq!(offsets, [0, 6, 11]);
        assert_eq!(data[..11], [0, 0, 1, 0x65, 1, 2, 0, 0, 1, 0x65, 3]);
        assert_eq!((data.len(), data[14]), (27, 0x0b));
    }
}
