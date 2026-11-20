//! NAL units to frames, frames to segments that start at a key frame.

use alloc::vec::Vec;

use crate::Codec;
use crate::nal::{self, Kind};

/// RTP's video clock.
pub const TICKS_PER_SECOND: u32 = 90_000;

/// The parameter sets a decoder needs before the first frame (the newest seen of each).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParameterSets {
    pub vps: Option<Vec<u8>>,
    pub sps: Option<Vec<u8>>,
    pub pps: Option<Vec<u8>>,
}

impl ParameterSets {
    pub fn complete(&self, codec: Codec) -> bool {
        self.sps.is_some() && self.pps.is_some() && (codec == Codec::H264 || self.vps.is_some())
    }

    /// Take a parameter set from the stream or the SDP. True when it changed what is held.
    pub fn take(&mut self, codec: Codec, nal: &[u8]) -> bool {
        let slot = match nal::kind(codec, nal) {
            Kind::VideoParameterSet => &mut self.vps,
            Kind::SequenceParameterSet => &mut self.sps,
            Kind::PictureParameterSet => &mut self.pps,
            _ => return false,
        };
        if slot.as_deref() == Some(nal) {
            return false;
        }
        *slot = Some(nal.to_vec());
        true
    }
}

/// One picture: its NAL units, each behind a 4-byte length (what an MP4 sample holds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub timestamp: u32,
    pub key: bool,
    pub data: Vec<u8>,
}

impl Frame {
    /// The picture as a decoder takes it from a stream: each NAL unit behind a start code,
    /// a key picture with the parameter sets in front (they are kept aside here, and a
    /// decoder that joins at a key picture needs them).
    pub fn annexb(&self, sets: &ParameterSets) -> Vec<u8> {
        const START: [u8; 4] = [0, 0, 0, 1];
        let mut out = Vec::with_capacity(self.data.len() + 128);
        if self.key {
            for set in [&sets.vps, &sets.sps, &sets.pps].into_iter().flatten() {
                out.extend_from_slice(&START);
                out.extend_from_slice(set);
            }
        }
        let mut at = 0;
        while at + 4 <= self.data.len() {
            let len = u32::from_be_bytes([self.data[at], self.data[at + 1], self.data[at + 2], self.data[at + 3]]) as usize;
            at += 4;
            let Some(nal) = self.data.get(at..at + len) else { break };
            out.extend_from_slice(&START);
            out.extend_from_slice(nal);
            at += len;
        }
        out
    }
}

/// NAL units with their RTP timestamps to frames. A frame ends when the timestamp changes
/// (cameras send every slice of a picture with one timestamp); parameter sets are kept
/// aside (they go into the file's header), delimiters and the rest stay with their picture.
pub struct Assembler {
    codec: Codec,
    pub sets: ParameterSets,
    current: Option<Frame>,
    has_slice: bool,
}

impl Assembler {
    pub fn new(codec: Codec) -> Assembler {
        Assembler { codec, sets: ParameterSets::default(), current: None, has_slice: false }
    }

    /// Feed one NAL unit. Returns the frame it completed, if any (the one before it).
    pub fn push(&mut self, timestamp: u32, nal: &[u8]) -> Option<Frame> {
        let kind = nal::kind(self.codec, nal);
        let mut done = None;
        if self.current.as_ref().is_some_and(|f| f.timestamp != timestamp) {
            done = self.flush();
        }
        match kind {
            Kind::VideoParameterSet | Kind::SequenceParameterSet | Kind::PictureParameterSet => {
                self.sets.take(self.codec, nal);
                return done;
            }
            Kind::KeySlice | Kind::Slice => self.has_slice = true,
            Kind::Other => {}
        }
        let frame = self.current.get_or_insert_with(|| Frame { timestamp, key: false, data: Vec::new() });
        frame.key |= kind == Kind::KeySlice;
        frame.data.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        frame.data.extend_from_slice(nal);
        done
    }

    /// The frame in progress, at the end of a stream. A "frame" without a slice (a
    /// delimiter or SEI alone) is nothing.
    pub fn flush(&mut self) -> Option<Frame> {
        let frame = self.current.take()?;
        core::mem::take(&mut self.has_slice).then_some(frame)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub size: u32,
    /// In ticks of `TICKS_PER_SECOND`.
    pub duration: u32,
    pub key: bool,
}

/// An AAC track as the camera describes it (nothing is decoded: the frames are copied).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioTrack {
    /// Samples per second: the track's clock.
    pub rate: u32,
    pub channels: u8,
    /// The AudioSpecificConfig, from the session description.
    pub config: Vec<u8>,
}

/// AAC samples per frame.
pub const AUDIO_FRAME: u32 = 1024;

/// A segment's sound: whole AAC frames, each `AUDIO_FRAME` samples long.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audio {
    pub track: AudioTrack,
    pub sizes: Vec<u32>,
    pub data: Vec<u8>,
}

/// A run of frames from a key frame up to the next cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub codec: Codec,
    pub sets: ParameterSets,
    /// The RTP timestamp of the first frame.
    pub start: u32,
    pub samples: Vec<Sample>,
    /// The samples' bytes, one after the other.
    pub data: Vec<u8>,
    /// The sound that arrived while the segment's pictures did, when the camera sends AAC.
    pub audio: Option<Audio>,
}

impl Segment {
    pub fn ticks(&self) -> u64 {
        self.samples.iter().map(|s| s.duration as u64).sum()
    }
}

/// Frames to segments: a segment starts at a key frame and ends before the first key
/// frame at or after `target` ticks, as FFmpeg's segment muxer cuts.
pub struct Segmenter {
    codec: Codec,
    /// Cut at the first key frame once a segment is this long.
    pub target: u32,
    /// Cut anyway (key frame or not) when a segment holds this many bytes: memory is
    /// bounded whatever the camera does.
    pub max_bytes: usize,
    /// The camera's AAC track, when it is recorded.
    pub audio: Option<AudioTrack>,
    current: Option<Segment>,
    last_timestamp: u32,
    last_duration: u32,
}

/// A step between two frames longer than this is a break in the stream, not a frame
/// time: the segment ends there.
const BREAK_TICKS: u32 = 5 * TICKS_PER_SECOND;

impl Segmenter {
    pub fn new(codec: Codec) -> Segmenter {
        Segmenter { codec, target: 10 * TICKS_PER_SECOND, max_bytes: 24 << 20, audio: None, current: None, last_timestamp: 0, last_duration: TICKS_PER_SECOND / 20 }
    }

    /// Feed one frame with the parameter sets in force. Returns the segment this frame
    /// ended. A key frame whose parameter sets are not the segment's starts a new one (a
    /// file has one header); sets that changed and changed back before the frame (a stream
    /// that repeats them in two spellings) are the same sets.
    pub fn push(&mut self, frame: Frame, sets: &ParameterSets) -> Option<Segment> {
        let mut done = None;
        if let Some(seg) = &mut self.current {
            let step = frame.timestamp.wrapping_sub(self.last_timestamp);
            // RTP timestamps of a camera stream go forward; a step "back" is a huge one here.
            let broken = step == 0 || step > BREAK_TICKS;
            let long_enough = frame.timestamp.wrapping_sub(seg.start) >= self.target;
            let cut = broken || (frame.key && (long_enough || seg.sets != *sets)) || seg.data.len() + frame.data.len() > self.max_bytes;
            let duration = if broken { self.last_duration } else { step };
            seg.samples.last_mut().expect("a segment has a first sample").duration = duration;
            self.last_duration = duration;
            if cut {
                done = self.current.take();
            }
        }
        if self.current.is_none() {
            // Nothing can be decoded before a key frame and its parameter sets.
            if !frame.key || !sets.complete(self.codec) {
                return done;
            }
            self.current = Some(Segment { codec: self.codec, sets: sets.clone(), start: frame.timestamp, samples: Vec::new(), data: Vec::new(), audio: self.audio.clone().map(|track| Audio { track, sizes: Vec::new(), data: Vec::new() }) });
        }
        let seg = self.current.as_mut().unwrap();
        seg.samples.push(Sample { size: frame.data.len() as u32, duration: self.last_duration, key: frame.key });
        seg.data.extend_from_slice(&frame.data);
        self.last_timestamp = frame.timestamp;
        done
    }

    /// One AAC frame, as it arrives: it belongs to the segment whose pictures are arriving
    /// (sound and pictures are matched by arrival, as cameras interleave them in order;
    /// sound before the first key frame has no pictures and is dropped).
    pub fn push_audio(&mut self, frame: &[u8]) {
        if let Some(Segment { audio: Some(audio), .. }) = &mut self.current {
            if audio.data.len() + frame.len() <= self.max_bytes / 8 {
                audio.sizes.push(frame.len() as u32);
                audio.data.extend_from_slice(frame);
            }
        }
    }

    /// The segment in progress, at the end of a stream (its last frame keeps the
    /// duration of the one before).
    pub fn flush(&mut self) -> Option<Segment> {
        self.current.take()
    }
}
