//! The picture record a decode client sends gpud (`gpu::NVDEC_PICTURE`, audit F8): what
//! the client's parser made of one access unit, in a fixed layout gpud checks before it
//! touches the GPU. gpud parses no stream; it calls [`check`], which refuses a record whose
//! sizes, counts or indexes are out of range and overwrites every field of the engine's
//! picture setup that addresses memory or sizes work with gpud's own values.
//!
//! Layout (little-endian):
//!
//! | Bytes | What |
//! |---|---|
//! | 0..64 | header: magic, width and height in macroblocks, surfaces, target surface, shown width and height, crop left and top, slice count, stream length (u32 each) |
//! | 64..64+0x300 | the engine's `nvdec_h264_pic_s` (`PIC_SETUP_BYTES`, padded) |
//! | then | `slice_count + 1` slice offsets (u32), the last one the end sequence's |
//! | then | `stream_len` bytes of slice data: each slice behind `00 00 01`, then `END` |

use alloc::vec::Vec;

use crate::dpb::SURFACES;
use crate::nvdec::{self, PIC_SETUP_BYTES, Plane};

pub const MAGIC: u32 = u32::from_le_bytes(*b"NVD2");
pub const HEADER_BYTES: usize = 64;
pub const SETUP_AT: usize = HEADER_BYTES;
pub const OFFSETS_AT: usize = HEADER_BYTES + 0x300;
/// Slices one picture may have.
pub const MAX_SLICES: usize = 1023;
/// The largest picture side gpud allocates surfaces for: 256 macroblocks, 4096 pixels.
pub const MAX_MBS: u32 = 256;
/// The end sequence the slice data closes with.
pub const END: [u8; 16] = [0, 0, 1, 0x0b, 0, 0, 0, 0, 0, 0, 1, 0x0b, 0, 0, 0, 0];

const H_MAGIC: usize = 0;
const H_WIDTH: usize = 4;
const H_HEIGHT: usize = 8;
const H_SURFACES: usize = 12;
const H_TARGET: usize = 16;
const H_SHOWN_W: usize = 20;
const H_SHOWN_H: usize = 24;
const H_LEFT: usize = 28;
const H_TOP: usize = 32;
const H_SLICES: usize = 36;
const H_STREAM: usize = 40;

/// The slice data buffer gpud keeps for a session of this size (an access unit is far
/// smaller than its picture; more is refused).
pub fn data_capacity(width_mbs: u32, height_mbs: u32) -> usize {
    (width_mbs as usize * 16 * height_mbs as usize * 16).max(256 << 10)
}

/// One picture as a client made it (`client::Stream::unit`).
#[derive(Clone, Debug)]
pub struct Record {
    pub width_mbs: u32,
    pub height_mbs: u32,
    /// Surfaces the session needs: the references and the picture being decoded.
    pub surfaces: u32,
    pub target: u32,
    pub shown: (u32, u32),
    pub crop: (u32, u32),
    pub setup: Vec<u8>,
    pub offsets: Vec<u32>,
    pub data: Vec<u8>,
}

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn get(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl Record {
    /// Bytes the record takes.
    pub fn len(&self) -> usize {
        OFFSETS_AT + self.offsets.len() * 4 + self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Write it at the start of `out`; None when it does not fit.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let len = self.len();
        if out.len() < len || self.setup.len() > OFFSETS_AT - SETUP_AT || self.offsets.is_empty() {
            return None;
        }
        out[..OFFSETS_AT].fill(0);
        put(out, H_MAGIC, MAGIC);
        put(out, H_WIDTH, self.width_mbs);
        put(out, H_HEIGHT, self.height_mbs);
        put(out, H_SURFACES, self.surfaces);
        put(out, H_TARGET, self.target);
        put(out, H_SHOWN_W, self.shown.0);
        put(out, H_SHOWN_H, self.shown.1);
        put(out, H_LEFT, self.crop.0);
        put(out, H_TOP, self.crop.1);
        put(out, H_SLICES, self.offsets.len() as u32 - 1);
        put(out, H_STREAM, self.data.len() as u32);
        out[SETUP_AT..SETUP_AT + self.setup.len()].copy_from_slice(&self.setup);
        for (i, o) in self.offsets.iter().enumerate() {
            put(out, OFFSETS_AT + i * 4, *o);
        }
        let at = OFFSETS_AT + self.offsets.len() * 4;
        out[at..at + self.data.len()].copy_from_slice(&self.data);
        Some(len)
    }
}

/// A record gpud may hand the engine: every size, count and index checked, and the
/// picture setup with gpud's own values wherever it addresses memory.
pub struct Checked<'a> {
    pub width_mbs: u32,
    pub height_mbs: u32,
    pub surfaces: usize,
    pub target: u8,
    pub shown: (usize, usize),
    pub crop: (usize, usize),
    pub setup: [u8; PIC_SETUP_BYTES],
    pub offsets: Vec<u32>,
    pub data: &'a [u8],
}

impl Checked<'_> {
    pub fn luma(&self) -> Plane {
        Plane { width: self.width_mbs as usize * 16, rows: self.height_mbs as usize * 16 }
    }
    pub fn chroma(&self) -> Plane {
        Plane { width: self.width_mbs as usize * 16, rows: self.height_mbs as usize * 8 }
    }
}

/// Check a record from a client (gpud: every one, before anything of it reaches the
/// engine). Refused: a size beyond `MAX_MBS`, surfaces outside 2..=SURFACES, a target or a
/// reference entry's surface at or past them, a shown window outside the picture, slice
/// counts and lengths outside the record or the session's data buffer, offsets that do not
/// increase inside the stream, the end sequence missing.
pub fn check(rec: &[u8]) -> Result<Checked<'_>, &'static str> {
    if rec.len() < OFFSETS_AT + 8 {
        return Err("a record shorter than its header");
    }
    if get(rec, H_MAGIC) != MAGIC {
        return Err("not a picture record");
    }
    let (w, h) = (get(rec, H_WIDTH), get(rec, H_HEIGHT));
    if w == 0 || h == 0 || w > MAX_MBS || h > MAX_MBS {
        return Err("a picture size out of range");
    }
    let surfaces = get(rec, H_SURFACES) as usize;
    if !(2..=SURFACES).contains(&surfaces) {
        return Err("a surface count out of range");
    }
    let target = get(rec, H_TARGET) as usize;
    if target >= surfaces {
        return Err("a target surface out of range");
    }
    let (width, height) = (w as usize * 16, h as usize * 16);
    let (shown_w, shown_h) = (get(rec, H_SHOWN_W) as usize, get(rec, H_SHOWN_H) as usize);
    let (left, top) = (get(rec, H_LEFT) as usize, get(rec, H_TOP) as usize);
    if shown_w == 0 || shown_h == 0 || shown_w % 2 != 0 || shown_h % 2 != 0 || left % 2 != 0 || top % 2 != 0 || left.saturating_add(shown_w) > width || top.saturating_add(shown_h) > height {
        return Err("a shown window outside the picture");
    }
    let slices = get(rec, H_SLICES) as usize;
    if slices == 0 || slices > MAX_SLICES {
        return Err("a slice count out of range");
    }
    let stream_len = get(rec, H_STREAM) as usize;
    let data_at = OFFSETS_AT + (slices + 1) * 4;
    if stream_len < END.len() + 4 || stream_len > data_capacity(w, h) || data_at.checked_add(stream_len).is_none_or(|end| end > rec.len()) {
        return Err("a stream length out of range");
    }
    let data = &rec[data_at..data_at + stream_len];
    let offsets: Vec<u32> = (0..=slices).map(|i| get(rec, OFFSETS_AT + i * 4)).collect();
    if offsets[0] != 0 || offsets.windows(2).any(|p| p[1] <= p[0]) || offsets[slices] as usize != stream_len - END.len() {
        return Err("slice offsets out of order or outside the stream");
    }
    if data[stream_len - END.len()..] != END {
        return Err("no end sequence");
    }
    let mut setup = [0u8; PIC_SETUP_BYTES];
    setup.copy_from_slice(&rec[SETUP_AT..SETUP_AT + PIC_SETUP_BYTES]);
    // Reference entries: surface (index:7) and co-located area (col_idx:5) of each.
    for e in 0..crate::dpb::MAX_REFS {
        let word = get(&setup, nvdec::DPB + e * 16);
        let (index, col) = ((word & 0x7F) as usize, (word >> 7 & 0x1F) as usize);
        if index >= surfaces || col >= surfaces {
            return Err("a reference surface out of range");
        }
    }
    // What addresses memory or sizes work is gpud's to say.
    let sizes = nvdec::sizes_in_mbs(w, h);
    let (luma, chroma) = (Plane { width, rows: height }, Plane { width, rows: height / 2 });
    put(&mut setup, nvdec::STREAM_LEN, stream_len as u32);
    put(&mut setup, nvdec::SLICE_COUNT, slices as u32);
    put(&mut setup, nvdec::MBHIST_BUFFER_SIZE, sizes.mbhist as u32);
    put(&mut setup, nvdec::FRAME_MBS_ONLY, 1);
    put(&mut setup, nvdec::PIC_WIDTH_IN_MBS, w);
    put(&mut setup, nvdec::FRAME_HEIGHT_IN_MBS, h);
    put(&mut setup, nvdec::SURFACE_FORMAT, nvdec::SURFACE_BLOCKS);
    put(&mut setup, nvdec::PITCH_LUMA, luma.pitch() as u32);
    put(&mut setup, nvdec::PITCH_CHROMA, chroma.pitch() as u32);
    put(&mut setup, nvdec::HIST_BUFFER_SIZE, (sizes.history / 256) as u32);
    // Frame pictures only (no MBAFF, field, bottom or second-field bits), 4:2:0.
    let a = get(&setup, nvdec::FLAGS_A) & !(1 | 1 << 5 | 1 << 6 | 1 << 7) & !(3 << 12) | 1 << 12;
    put(&mut setup, nvdec::FLAGS_A, a);
    // CurrPicIdx:7 at bit 2, CurrColIdx:5 at bit 9: the target.
    let b = get(&setup, nvdec::FLAGS_B) & !(0x7F << 2 | 0x1F << 9) | (target as u32) << 2 | (target as u32) << 9;
    put(&mut setup, nvdec::FLAGS_B, b);
    Ok(Checked { width_mbs: w, height_mbs: h, surfaces, target: target as u8, shown: (shown_w, shown_h), crop: (left, top), setup, offsets, data })
}
