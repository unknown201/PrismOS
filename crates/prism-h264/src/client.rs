//! A decode client's side of a stream (audit F8): it parses the camera's access units (the
//! parameter sets, slice headers, the DPB and picture order counts) and makes each picture
//! a [`wire::Record`] for gpud, which parses nothing. This is what gpud's `nvdec_unit` did;
//! it runs in the program that owns the stream (its linuxd instance, the recorder).

use alloc::string::String;
use alloc::vec::Vec;

use crate::dpb::{Dpb, SURFACES};
use crate::nvdec::{self, Plane};
use crate::wire::{self, Record};
use crate::{NAL_IDR, NAL_PPS, NAL_SLICE, NAL_SPS, Pps, Result, SliceHeader, Sps, nal_units, slice_pps_id};

/// One H.264 stream being decoded: what the client keeps from one access unit to the next.
#[derive(Default)]
pub struct Stream {
    sps: Vec<Sps>,
    pps: Vec<Pps>,
    dpb: Dpb,
    /// An IDR picture has been seen: what follows can be decoded.
    started: bool,
    /// The size the pictures so far had (width and height in macroblocks, surfaces).
    key: Option<(u16, u16, usize)>,
}

impl Stream {
    pub fn new() -> Self {
        Self::default()
    }

    /// gpud refused or failed the last picture: what follows cannot refer to it, so the
    /// stream waits for its next IDR picture.
    pub fn failed(&mut self) {
        self.started = false;
    }

    /// One access unit (Annex B: a picture's NAL units, with any parameter sets before
    /// them). Ok(None): nothing to decode (no picture in it, or before the stream's first
    /// IDR picture); nothing need be sent.
    pub fn unit(&mut self, unit: &[u8]) -> Result<Option<Record>> {
        let mut slices: Vec<&[u8]> = Vec::new();
        for n in nal_units(unit) {
            match n.kind {
                NAL_SPS => {
                    let sps = Sps::parse(n.bytes)?;
                    self.sps.retain(|x| x.id != sps.id);
                    // A stream sends a few; a hostile one cannot make the list grow.
                    if self.sps.len() >= 32 {
                        self.sps.remove(0);
                    }
                    self.sps.push(sps);
                }
                NAL_PPS => {
                    let chroma = self.sps.last().ok_or("a picture parameter set before any sequence parameter set")?.chroma_format_idc;
                    let pps = Pps::parse(n.bytes, chroma)?;
                    self.pps.retain(|x| x.id != pps.id);
                    if self.pps.len() >= 256 {
                        self.pps.remove(0);
                    }
                    self.pps.push(pps);
                }
                NAL_SLICE | NAL_IDR => {
                    if slices.len() >= wire::MAX_SLICES {
                        return Err(alloc::format!("a picture of more than {} slices", wire::MAX_SLICES));
                    }
                    slices.push(n.bytes);
                }
                _ => {}
            }
        }
        let Some(&first) = slices.first() else { return Ok(None) };
        let pps_id = slice_pps_id(first)?;
        let sets = self.pps.iter().find(|p| p.id == pps_id).and_then(|p| Some((self.sps.iter().find(|x| x.id == p.sps_id)?.clone(), p.clone())));
        let Some((sps, pps)) = sets else {
            // A stream joined in the middle: its parameter sets come with the next IDR.
            return if self.started { Err(String::from("a slice names parameter sets the stream has not sent")) } else { Ok(None) };
        };
        let header = SliceHeader::parse(first, &sps, &pps)?;
        let (w, h) = (sps.width_in_mbs, sps.frame_height_in_mbs());
        if w == 0 || h == 0 || w as u32 > wire::MAX_MBS || h as u32 > wire::MAX_MBS {
            return Err(alloc::format!("a picture of {w}x{h} macroblocks"));
        }
        let surfaces = (sps.max_num_ref_frames as usize).clamp(1, SURFACES - 1) + 1;
        let key = (w, h, surfaces);
        if self.key.is_some_and(|k| k != key) {
            // Another size from here on: a new sequence, which starts at an IDR picture.
            self.dpb = Default::default();
            self.started = false;
        }
        self.key = Some(key);
        if header.idr {
            self.started = true;
        }
        if !self.started {
            return Ok(None);
        }
        let (width, height) = (w as usize * 16, h as usize * 16);
        // What is displayed of the coded picture (the crop is in luma samples, even).
        let (shown_w, shown_h) = (sps.size().0 & !1, sps.size().1 & !1);
        let (left, top) = (sps.crop[0] as u32 & !1, sps.crop[2] as u32 & !1);
        if shown_w == 0 || shown_h == 0 || (left + shown_w) as usize > width || (top + shown_h) as usize > height {
            return Err(String::from("the stream's size or cropping leaves no picture"));
        }
        let poc = self.dpb.poc(&sps, &header)?;
        let target = self.dpb.free_surface();
        if target as usize >= surfaces {
            return Err(alloc::format!("the stream holds more than its {} reference frames", surfaces - 1));
        }
        let (data, offsets) = nvdec::slice_data(&slices);
        if data.len() > wire::data_capacity(w as u32, h as u32) {
            return Err(alloc::format!("an access unit of {} bytes", data.len()));
        }
        let (luma, chroma) = (Plane { width, rows: height }, Plane { width, rows: height / 2 });
        let pic = nvdec::Picture { stream_len: data.len() as u32, slice_count: slices.len() as u32, pitch_luma: luma.pitch() as u32, pitch_chroma: chroma.pitch() as u32, index: target, reference: header.ref_idc != 0, field_order_cnt: poc };
        let setup = nvdec::h264_pic_setup(&sps, &pps, &header, &pic, &self.dpb.refs)?;
        // The picture takes its place among the references now; if gpud does not decode
        // it, `failed` makes the stream wait for an IDR, which starts the references over.
        self.dpb.mark(&sps, &header, target, poc);
        Ok(Some(Record { width_mbs: w as u32, height_mbs: h as u32, surfaces: surfaces as u32, target: target as u32, shown: (shown_w, shown_h), crop: (left, top), setup, offsets, data }))
    }
}
