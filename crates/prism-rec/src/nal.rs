//! NAL units: their kinds, and the fields of a sequence parameter set a container needs.

use alloc::vec::Vec;

use crate::Codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// H.265 only.
    VideoParameterSet,
    SequenceParameterSet,
    PictureParameterSet,
    /// A slice of a picture decoding can start at (H.264 IDR; H.265 IRAP).
    KeySlice,
    Slice,
    /// Delimiters, SEI, filler: carried along, never needed.
    Other,
}

pub fn kind(codec: Codec, nal: &[u8]) -> Kind {
    let Some(&first) = nal.first() else { return Kind::Other };
    match codec {
        Codec::H264 => match first & 0x1f {
            1..=4 => Kind::Slice,
            5 => Kind::KeySlice,
            7 => Kind::SequenceParameterSet,
            8 => Kind::PictureParameterSet,
            _ => Kind::Other,
        },
        Codec::H265 => match first >> 1 & 0x3f {
            0..=9 => Kind::Slice,
            16..=21 => Kind::KeySlice,
            32 => Kind::VideoParameterSet,
            33 => Kind::SequenceParameterSet,
            34 => Kind::PictureParameterSet,
            _ => Kind::Other,
        },
    }
}

/// Does this slice begin a picture? (`first_mb_in_slice` = 0 in H.264, the first bit of
/// the slice header in H.265.) Cameras that send a picture as several slices with one RTP
/// timestamp need no such test; it is for streams whose timestamps repeat.
pub fn begins_picture(codec: Codec, nal: &[u8]) -> bool {
    match codec {
        Codec::H264 => nal.get(1).is_some_and(|b| b & 0x80 != 0),
        Codec::H265 => nal.get(2).is_some_and(|b| b & 0x80 != 0),
    }
}

/// A NAL unit's payload with the emulation prevention bytes (00 00 03) removed.
pub fn rbsp(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

/// Bits of an RBSP, most significant first, with the Exp-Golomb codes of the standards.
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.at / 8)?;
        let b = byte >> (7 - self.at % 8) & 1;
        self.at += 1;
        Some(b as u32)
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v = 0;
        for _ in 0..n {
            v = v << 1 | self.bit()?;
        }
        Some(v)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.at += n;
        (self.at <= self.data.len() * 8).then_some(())
    }

    /// ue(v).
    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        Some((1u32 << zeros) - 1 + self.bits(zeros)?)
    }

    /// se(v).
    fn se(&mut self) -> Option<i32> {
        let k = self.ue()?;
        Some(if k % 2 == 1 { k.div_ceil(2) as i32 } else { -((k / 2) as i32) })
    }
}

/// What a sample entry needs from a sequence parameter set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sps {
    /// The picture as displayed (after cropping).
    pub width: u32,
    pub height: u32,
    /// H.264: profile_idc, the constraint byte, level_idc. H.265: the 12 bytes of the
    /// general profile, tier and level.
    pub profile: Vec<u8>,
    /// chroma_format_idc and the bit depths minus 8 (luma, chroma).
    pub chroma_format: u8,
    pub bit_depth_luma_minus8: u8,
    pub bit_depth_chroma_minus8: u8,
    /// H.265: sps_max_sub_layers_minus1 + 1 and the temporal nesting flag.
    pub temporal_layers: u8,
    pub temporal_nested: bool,
}

/// Read a sequence parameter set (a whole NAL unit, header included). None: not one this
/// reader can follow to the picture size.
pub fn parse_sps(codec: Codec, nal: &[u8]) -> Option<Sps> {
    match codec {
        Codec::H264 => parse_h264_sps(nal),
        Codec::H265 => parse_h265_sps(nal),
    }
}

fn parse_h264_sps(nal: &[u8]) -> Option<Sps> {
    let data = rbsp(nal.get(1..)?);
    let profile = data.get(..3)?.to_vec();
    let mut b = Bits { data: &data, at: 24 };
    b.ue()?; // seq_parameter_set_id
    let mut chroma = 1;
    let mut separate = false;
    let (mut depth_luma, mut depth_chroma) = (0, 0);
    if matches!(profile[0], 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) {
        chroma = b.ue()?;
        if chroma == 3 {
            separate = b.bit()? == 1;
        }
        depth_luma = b.ue()?;
        depth_chroma = b.ue()?;
        b.bit()?; // qpprime_y_zero_transform_bypass_flag
        if b.bit()? == 1 {
            // seq_scaling_matrix_present_flag: the lists are skipped, value by value.
            for i in 0..if chroma != 3 { 8 } else { 12 } {
                if b.bit()? == 1 {
                    let (mut last, mut next) = (8i32, 8i32);
                    for _ in 0..if i < 6 { 16 } else { 64 } {
                        if next != 0 {
                            next = (last + b.se()? + 256) % 256;
                        }
                        last = if next == 0 { last } else { next };
                    }
                }
            }
        }
    }
    b.ue()?; // log2_max_frame_num_minus4
    match b.ue()? {
        0 => {
            b.ue()?;
        }
        1 => {
            b.bit()?;
            b.se()?;
            b.se()?;
            for _ in 0..b.ue()? {
                b.se()?;
            }
        }
        _ => {}
    }
    b.ue()?; // max_num_ref_frames
    b.bit()?; // gaps_in_frame_num_value_allowed_flag
    let width_mbs = b.ue()? + 1;
    let height_map_units = b.ue()? + 1;
    let frame_mbs_only = b.bit()?;
    if frame_mbs_only == 0 {
        b.bit()?; // mb_adaptive_frame_field_flag
    }
    b.bit()?; // direct_8x8_inference_flag
    let (mut left, mut right, mut top, mut bottom) = (0, 0, 0, 0);
    if b.bit()? == 1 {
        left = b.ue()?;
        right = b.ue()?;
        top = b.ue()?;
        bottom = b.ue()?;
    }
    // Crop units: chroma subsampling, and two field rows per unit in an interlaced stream.
    let chroma_array = if separate { 0 } else { chroma };
    let (sub_w, sub_h) = match chroma_array {
        1 => (2, 2),
        2 => (2, 1),
        _ => (1, 1),
    };
    let crop_x = if chroma_array == 0 { 1 } else { sub_w };
    let crop_y = (if chroma_array == 0 { 1 } else { sub_h }) * (2 - frame_mbs_only);
    let width = (width_mbs * 16).checked_sub((left + right) * crop_x)?;
    let height = (height_map_units * 16 * (2 - frame_mbs_only)).checked_sub((top + bottom) * crop_y)?;
    Some(Sps {
        width,
        height,
        profile,
        chroma_format: chroma as u8,
        bit_depth_luma_minus8: depth_luma as u8,
        bit_depth_chroma_minus8: depth_chroma as u8,
        temporal_layers: 1,
        temporal_nested: false,
    })
}

fn parse_h265_sps(nal: &[u8]) -> Option<Sps> {
    let data = rbsp(nal.get(2..)?);
    let mut b = Bits { data: &data, at: 0 };
    b.bits(4)?; // sps_video_parameter_set_id
    let max_sub_layers_minus1 = b.bits(3)?;
    let temporal_nested = b.bit()? == 1;
    // profile_tier_level: 12 bytes for the general part, byte aligned here.
    let profile = data.get(1..13)?.to_vec();
    b.skip(96)?;
    let mut present = [(false, false); 8];
    for flags in present.iter_mut().take(max_sub_layers_minus1 as usize) {
        *flags = (b.bit()? == 1, b.bit()? == 1);
    }
    if max_sub_layers_minus1 > 0 {
        b.skip(2 * (8 - max_sub_layers_minus1 as usize))?;
    }
    for &(profile_present, level_present) in present.iter().take(max_sub_layers_minus1 as usize) {
        if profile_present {
            b.skip(88)?;
        }
        if level_present {
            b.skip(8)?;
        }
    }
    b.ue()?; // sps_seq_parameter_set_id
    let chroma = b.ue()?;
    if chroma == 3 {
        b.bit()?; // separate_colour_plane_flag
    }
    let mut width = b.ue()?;
    let mut height = b.ue()?;
    if b.bit()? == 1 {
        let (left, right, top, bottom) = (b.ue()?, b.ue()?, b.ue()?, b.ue()?);
        let (sub_w, sub_h) = match chroma {
            1 => (2, 2),
            2 => (2, 1),
            _ => (1, 1),
        };
        width = width.checked_sub((left + right) * sub_w)?;
        height = height.checked_sub((top + bottom) * sub_h)?;
    }
    let luma = b.ue()?;
    let chroma_depth = b.ue()?;
    Some(Sps {
        width,
        height,
        profile,
        chroma_format: chroma as u8,
        bit_depth_luma_minus8: luma as u8,
        bit_depth_chroma_minus8: chroma_depth as u8,
        temporal_layers: max_sub_layers_minus1 as u8 + 1,
        temporal_nested,
    })
}
