//! A segment as an MP4 file: `ftyp`, then the index (`moov`), then the pictures (`mdat`).
//! The index is first, which is what FFmpeg's `+faststart` arranges after the fact: a
//! reader has the whole description in the file's first kilobytes.

use alloc::vec::Vec;

use crate::Codec;
use crate::nal;
use crate::segment::{AUDIO_FRAME, Segment, TICKS_PER_SECOND};

/// Why a segment could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The segment has no samples.
    Empty,
    /// A parameter set is missing or its picture size could not be read.
    ParameterSets,
    /// Larger than a 32-bit MP4 holds (never, with the segmenter's byte bound).
    TooLarge,
}

/// An MP4 box: its size is patched in when it is closed.
struct Out(Vec<u8>);

impl Out {
    fn open(&mut self, kind: &[u8; 4]) -> usize {
        let at = self.0.len();
        self.0.extend_from_slice(&[0; 4]);
        self.0.extend_from_slice(kind);
        at
    }

    /// A "full box": version and flags after the header.
    fn open_full(&mut self, kind: &[u8; 4], version: u8, flags: u32) -> usize {
        let at = self.open(kind);
        self.u32(u32::from(version) << 24 | flags);
        at
    }

    fn close(&mut self, at: usize) {
        let size = (self.0.len() - at) as u32;
        self.0[at..at + 4].copy_from_slice(&size.to_be_bytes());
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }

    fn zeros(&mut self, n: usize) {
        self.0.resize(self.0.len() + n, 0);
    }
}

/// The identity matrix of `mvhd` and `tkhd`.
const MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

/// The file for `segment`: playable by itself, one video track, times starting at 0.
pub fn write(segment: &Segment) -> Result<Vec<u8>, Error> {
    if segment.samples.is_empty() {
        return Err(Error::Empty);
    }
    let sps_nal = segment.sets.sps.as_deref().ok_or(Error::ParameterSets)?;
    let pps_nal = segment.sets.pps.as_deref().ok_or(Error::ParameterSets)?;
    let sps = nal::parse_sps(segment.codec, sps_nal).ok_or(Error::ParameterSets)?;
    let duration = u32::try_from(segment.ticks()).map_err(|_| Error::TooLarge)?;
    // Sound, when the camera sent frames this segment: a second track.
    let audio = segment.audio.as_ref().filter(|a| !a.sizes.is_empty() && a.track.rate > 0 && a.track.config.len() < 64);
    let audio_samples = audio.map_or(0, |a| a.sizes.len() as u64 * u64::from(AUDIO_FRAME));
    let audio_ticks = audio.map_or(0, |a| audio_samples * u64::from(TICKS_PER_SECOND) / u64::from(a.track.rate));
    let audio_ticks = u32::try_from(audio_ticks).map_err(|_| Error::TooLarge)?;
    let audio_samples = u32::try_from(audio_samples).map_err(|_| Error::TooLarge)?;
    if segment.data.len() > u32::MAX as usize - (1 << 20) {
        return Err(Error::TooLarge);
    }
    let mut o = Out(Vec::with_capacity(segment.data.len() + 2048 + segment.samples.len() * 12));

    let ftyp = o.open(b"ftyp");
    o.bytes(b"isom");
    o.u32(0x200);
    o.bytes(b"isomiso2mp41");
    o.bytes(if segment.codec == Codec::H264 { b"avc1" } else { b"hvc1" });
    o.close(ftyp);

    let moov = o.open(b"moov");
    let mvhd = o.open_full(b"mvhd", 0, 0);
    o.u32(0); // creation and modification times: not kept (the file's name is its time)
    o.u32(0);
    o.u32(TICKS_PER_SECOND);
    o.u32(duration.max(audio_ticks));
    o.u32(0x0001_0000); // rate 1.0
    o.u16(0x0100); // volume
    o.zeros(10);
    MATRIX.iter().for_each(|m| o.u32(*m));
    o.zeros(24);
    o.u32(if audio.is_some() { 3 } else { 2 }); // next track id
    o.close(mvhd);

    let trak = o.open(b"trak");
    let tkhd = o.open_full(b"tkhd", 0, 3); // enabled, in the movie
    o.u32(0);
    o.u32(0);
    o.u32(1); // track id
    o.u32(0);
    o.u32(duration);
    o.zeros(8);
    o.u16(0); // layer
    o.u16(0); // alternate group
    o.u16(0); // volume (video)
    o.u16(0);
    MATRIX.iter().for_each(|m| o.u32(*m));
    o.u32(sps.width << 16);
    o.u32(sps.height << 16);
    o.close(tkhd);

    let mdia = o.open(b"mdia");
    let mdhd = o.open_full(b"mdhd", 0, 0);
    o.u32(0);
    o.u32(0);
    o.u32(TICKS_PER_SECOND);
    o.u32(duration);
    o.u16(0x55c4); // language: undetermined
    o.u16(0);
    o.close(mdhd);
    let hdlr = o.open_full(b"hdlr", 0, 0);
    o.u32(0);
    o.bytes(b"vide");
    o.zeros(12);
    o.bytes(b"VideoHandler\0");
    o.close(hdlr);

    let minf = o.open(b"minf");
    let vmhd = o.open_full(b"vmhd", 0, 1);
    o.zeros(8);
    o.close(vmhd);
    let dinf = o.open(b"dinf");
    let dref = o.open_full(b"dref", 0, 0);
    o.u32(1);
    let url = o.open_full(b"url ", 0, 1); // the media is in this file
    o.close(url);
    o.close(dref);
    o.close(dinf);

    let stbl = o.open(b"stbl");
    let stsd = o.open_full(b"stsd", 0, 0);
    o.u32(1);
    let entry = o.open(if segment.codec == Codec::H264 { b"avc1" } else { b"hvc1" });
    o.zeros(6);
    o.u16(1); // data reference index
    o.zeros(16);
    o.u16(sps.width as u16);
    o.u16(sps.height as u16);
    o.u32(0x0048_0000); // 72 dpi
    o.u32(0x0048_0000);
    o.u32(0);
    o.u16(1); // frames per sample
    o.zeros(32); // compressor name
    o.u16(0x0018); // depth
    o.u16(0xffff);
    match segment.codec {
        Codec::H264 => {
            let c = o.open(b"avcC");
            o.u8(1);
            o.bytes(&sps.profile); // profile, constraints, level
            o.u8(0xff); // 4-byte NAL lengths
            o.u8(0xe1); // one sequence parameter set
            o.u16(sps_nal.len() as u16);
            o.bytes(sps_nal);
            o.u8(1);
            o.u16(pps_nal.len() as u16);
            o.bytes(pps_nal);
            if matches!(sps.profile[0], 100 | 110 | 122 | 144) {
                o.u8(0xfc | sps.chroma_format);
                o.u8(0xf8 | sps.bit_depth_luma_minus8);
                o.u8(0xf8 | sps.bit_depth_chroma_minus8);
                o.u8(0);
            }
            o.close(c);
        }
        Codec::H265 => {
            let vps_nal = segment.sets.vps.as_deref().ok_or(Error::ParameterSets)?;
            let c = o.open(b"hvcC");
            o.u8(1);
            o.bytes(&sps.profile[..11]); // profile space, tier, profile, compatibility, constraints
            o.u8(sps.profile[11]); // level
            o.u16(0xf000); // min_spatial_segmentation_idc: unknown
            o.u8(0xfc); // parallelism: unknown
            o.u8(0xfc | sps.chroma_format);
            o.u8(0xf8 | sps.bit_depth_luma_minus8);
            o.u8(0xf8 | sps.bit_depth_chroma_minus8);
            o.u16(0); // average frame rate: unknown
            // constant frame rate unknown, temporal layers, nesting, 4-byte NAL lengths
            o.u8(sps.temporal_layers << 3 | u8::from(sps.temporal_nested) << 2 | 3);
            o.u8(3);
            for (kind, set) in [(32u8, vps_nal), (33, sps_nal), (34, pps_nal)] {
                o.u8(0x80 | kind); // the array holds every set of its kind
                o.u16(1);
                o.u16(set.len() as u16);
                o.bytes(set);
            }
            o.close(c);
        }
    }
    o.close(entry);
    o.close(stsd);

    // Sample times: runs of equal durations.
    let stts = o.open_full(b"stts", 0, 0);
    let count_at = o.0.len();
    o.u32(0);
    let mut runs = 0u32;
    let mut i = 0;
    while i < segment.samples.len() {
        let d = segment.samples[i].duration;
        let n = segment.samples[i..].iter().take_while(|s| s.duration == d).count();
        o.u32(n as u32);
        o.u32(d);
        runs += 1;
        i += n;
    }
    o.0[count_at..count_at + 4].copy_from_slice(&runs.to_be_bytes());
    o.close(stts);

    // Key frames (sample numbers from 1).
    let stss = o.open_full(b"stss", 0, 0);
    let keys: Vec<u32> = segment.samples.iter().enumerate().filter(|(_, s)| s.key).map(|(i, _)| i as u32 + 1).collect();
    o.u32(keys.len() as u32);
    keys.iter().for_each(|k| o.u32(*k));
    o.close(stss);

    // One chunk holds every sample.
    let stsc = o.open_full(b"stsc", 0, 0);
    o.u32(1);
    o.u32(1);
    o.u32(segment.samples.len() as u32);
    o.u32(1);
    o.close(stsc);

    let stsz = o.open_full(b"stsz", 0, 0);
    o.u32(0);
    o.u32(segment.samples.len() as u32);
    segment.samples.iter().for_each(|s| o.u32(s.size));
    o.close(stsz);

    let stco = o.open_full(b"stco", 0, 0);
    o.u32(1);
    let offset_at = o.0.len();
    o.u32(0);
    o.close(stco);

    o.close(stbl);
    o.close(minf);
    o.close(mdia);
    o.close(trak);

    let mut audio_offset_at = 0;
    if let Some(a) = audio {
        let trak = o.open(b"trak");
        let tkhd = o.open_full(b"tkhd", 0, 3);
        o.u32(0);
        o.u32(0);
        o.u32(2); // track id
        o.u32(0);
        o.u32(audio_ticks);
        o.zeros(8);
        o.u16(0); // layer
        o.u16(1); // alternate group
        o.u16(0x0100); // volume
        o.u16(0);
        MATRIX.iter().for_each(|m| o.u32(*m));
        o.u32(0);
        o.u32(0);
        o.close(tkhd);
        let mdia = o.open(b"mdia");
        let mdhd = o.open_full(b"mdhd", 0, 0);
        o.u32(0);
        o.u32(0);
        o.u32(a.track.rate);
        o.u32(audio_samples);
        o.u16(0x55c4);
        o.u16(0);
        o.close(mdhd);
        let hdlr = o.open_full(b"hdlr", 0, 0);
        o.u32(0);
        o.bytes(b"soun");
        o.zeros(12);
        o.bytes(b"SoundHandler\0");
        o.close(hdlr);
        let minf = o.open(b"minf");
        let smhd = o.open_full(b"smhd", 0, 0);
        o.u32(0);
        o.close(smhd);
        let dinf = o.open(b"dinf");
        let dref = o.open_full(b"dref", 0, 0);
        o.u32(1);
        let url = o.open_full(b"url ", 0, 1);
        o.close(url);
        o.close(dref);
        o.close(dinf);
        let stbl = o.open(b"stbl");
        let stsd = o.open_full(b"stsd", 0, 0);
        o.u32(1);
        let entry = o.open(b"mp4a");
        o.zeros(6);
        o.u16(1); // data reference index
        o.zeros(8);
        o.u16(u16::from(a.track.channels));
        o.u16(16); // bits per sample
        o.u32(0);
        o.u32(a.track.rate.min(0xffff) << 16);
        let esds = o.open_full(b"esds", 0, 0);
        let config = a.track.config.len() as u8;
        o.u8(3); // the stream's descriptor
        o.u8(3 + 2 + 13 + 2 + config + 3);
        o.u16(2);
        o.u8(0);
        o.u8(4); // its decoder: MPEG-4 audio
        o.u8(13 + 2 + config);
        o.u8(0x40);
        o.u8(0x15);
        o.zeros(3 + 4 + 4); // buffer size and bit rates: not known
        o.u8(5); // the AudioSpecificConfig
        o.u8(config);
        o.bytes(&a.track.config);
        o.u8(6);
        o.u8(1);
        o.u8(2);
        o.close(esds);
        o.close(entry);
        o.close(stsd);
        let stts = o.open_full(b"stts", 0, 0);
        o.u32(1);
        o.u32(a.sizes.len() as u32);
        o.u32(AUDIO_FRAME);
        o.close(stts);
        let stsc = o.open_full(b"stsc", 0, 0);
        o.u32(1);
        o.u32(1);
        o.u32(a.sizes.len() as u32);
        o.u32(1);
        o.close(stsc);
        let stsz = o.open_full(b"stsz", 0, 0);
        o.u32(0);
        o.u32(a.sizes.len() as u32);
        a.sizes.iter().for_each(|s| o.u32(*s));
        o.close(stsz);
        let stco = o.open_full(b"stco", 0, 0);
        o.u32(1);
        audio_offset_at = o.0.len();
        o.u32(0);
        o.close(stco);
        o.close(stbl);
        o.close(minf);
        o.close(mdia);
        o.close(trak);
    }
    o.close(moov);

    let mdat = o.open(b"mdat");
    let data_at = o.0.len() as u32;
    o.0[offset_at..offset_at + 4].copy_from_slice(&data_at.to_be_bytes());
    o.bytes(&segment.data);
    if let Some(a) = audio {
        let at = o.0.len() as u32;
        o.0[audio_offset_at..audio_offset_at + 4].copy_from_slice(&at.to_be_bytes());
        o.bytes(&a.data);
    }
    o.close(mdat);
    Ok(o.0)
}
