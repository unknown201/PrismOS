//! What NVIDIA's video decoder is told about an H.264 picture: `nvdec_h264_pic_s` of
//! open-gpu-doc's `classes/video/nvdec_drv.h`, and the buffer sizes its work areas need.
//!
//! The structure is written field by field at the offsets the C declaration gives on a
//! little-endian machine (bit fields from the least significant bit). Its first member,
//! `nvdec_pass2_otf_s`, is 52 bytes (three arrays of four words and a word of flags; the
//! header's "0x10 bytes" comment is stale), which makes the whole 0x2FC bytes.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Pps, Result, SliceHeader, Sps};

pub const PIC_SETUP_BYTES: usize = 0x2FC;

// Offsets of nvdec_h264_pic_s.
const STREAM_LEN: usize = 0x48;
const SLICE_COUNT: usize = 0x4C;
const MBHIST_BUFFER_SIZE: usize = 0x50;
const LOG2_MAX_POC_LSB_MINUS4: usize = 0x58;
const DELTA_PIC_ORDER_ALWAYS_ZERO: usize = 0x5C;
const FRAME_MBS_ONLY: usize = 0x60;
const PIC_WIDTH_IN_MBS: usize = 0x64;
const FRAME_HEIGHT_IN_MBS: usize = 0x68;
const ENTROPY_CODING_MODE: usize = 0x70;
const PIC_ORDER_PRESENT: usize = 0x74;
const NUM_REF_IDX_L0: usize = 0x78;
const NUM_REF_IDX_L1: usize = 0x7C;
const DEBLOCKING_CONTROL_PRESENT: usize = 0x80;
const REDUNDANT_PIC_CNT_PRESENT: usize = 0x84;
const TRANSFORM_8X8_MODE: usize = 0x88;
const PITCH_LUMA: usize = 0x8C;
const PITCH_CHROMA: usize = 0x90;
const HIST_BUFFER_SIZE: usize = 0xAC;
const FLAGS_A: usize = 0xB0;
const FLAGS_B: usize = 0xB4;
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
    let (w, h) = (sps.width_in_mbs as u64, sps.frame_height_in_mbs() as u64);
    let align = |v: u64, a: u64| v.div_ceil(a) * a;
    Sizes { coloc_per_picture: align(align(h, 2) * (w * 64) - 63, 0x100), mbhist: align(w * 104, 0x100), history: align(w * 0x200 + 0x1100, 0x200) }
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

/// `nvdec_h264_pic_s` for a frame picture with no reference pictures listed (an intra
/// picture; references are added to the DPB array at [`DPB`] by the caller).
pub fn h264_pic_setup(sps: &Sps, pps: &Pps, slice: &SliceHeader, pic: &Picture) -> Result<Vec<u8>> {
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
    fn the_picture_setup_of_an_intra_frame() {
        let hex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<u8>>();
        let sps = Sps::parse(&hex("6764101eacb81407b7fe00120020dc0808150000030001000003003204")).unwrap();
        let pps = Pps::parse(&hex("68ee0f2c8b"), 1).unwrap();
        let slice = SliceHeader::parse(&hex("65888413fff0691ac416e9"), &sps, &pps).unwrap();
        let pic = Picture { stream_len: 1000, slice_count: 1, pitch_luma: 640, pitch_chroma: 640, index: 0, reference: true, field_order_cnt: [0, 0] };
        let b = h264_pic_setup(&sps, &pps, &slice, &pic).unwrap();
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
        let later = h264_pic_setup(&sps, &pps, &SliceHeader { frame_num: 5, ..slice.clone() }, &Picture { index: 3, ..pic }).unwrap();
        assert_eq!(u32::from_le_bytes(later[FLAGS_B..FLAGS_B + 4].try_into().unwrap()), 3 << 2 | 3 << 9 | 5 << 14);
    }

    #[test]
    fn slices_behind_start_codes() {
        let (data, offsets) = slice_data(&[&[0x65, 1, 2], &[0x65, 3]]);
        assert_eq!(offsets, [0, 6, 11]);
        assert_eq!(data[..11], [0, 0, 1, 0x65, 1, 2, 0, 0, 1, 0x65, 3]);
        assert_eq!((data.len(), data[14]), (27, 0x0b));
    }
}
