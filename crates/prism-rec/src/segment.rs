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

/// NAL units with their RTP timestamps to frames. A frame ends when the timestamp changes
/// (cameras send every slice of a picture with one timestamp); parameter sets are kept
/// aside (they go into the file's header), delimiters and the rest stay with their picture.
pub struct Assembler {
    codec: Codec,
    pub sets: ParameterSets,
    /// Set when a parameter set changed since the last frame was handed out: the next
    /// segment must not share a header with the pictures before.
    pub sets_changed: bool,
    current: Option<Frame>,
    has_slice: bool,
}

impl Assembler {
    pub fn new(codec: Codec) -> Assembler {
        Assembler { codec, sets: ParameterSets::default(), sets_changed: false, current: None, has_slice: false }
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
                if self.sets.take(self.codec, nal) {
                    self.sets_changed = true;
                }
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
    current: Option<Segment>,
    last_timestamp: u32,
    last_duration: u32,
}

/// A step between two frames longer than this is a break in the stream, not a frame
/// time: the segment ends there.
const BREAK_TICKS: u32 = 5 * TICKS_PER_SECOND;

impl Segmenter {
    pub fn new(codec: Codec) -> Segmenter {
        Segmenter { codec, target: 10 * TICKS_PER_SECOND, max_bytes: 24 << 20, current: None, last_timestamp: 0, last_duration: TICKS_PER_SECOND / 20 }
    }

    /// Feed one frame with the parameter sets in force (`sets_changed`: they differ from
    /// those of the frames before, see `Assembler`). Returns the segment this frame ended.
    pub fn push(&mut self, frame: Frame, sets: &ParameterSets, sets_changed: bool) -> Option<Segment> {
        let mut done = None;
        if let Some(seg) = &mut self.current {
            let step = frame.timestamp.wrapping_sub(self.last_timestamp);
            // RTP timestamps of a camera stream go forward; a step "back" is a huge one here.
            let broken = step == 0 || step > BREAK_TICKS;
            let long_enough = frame.timestamp.wrapping_sub(seg.start) >= self.target;
            let cut = broken || (frame.key && (long_enough || sets_changed)) || seg.data.len() + frame.data.len() > self.max_bytes;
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
            self.current = Some(Segment { codec: self.codec, sets: sets.clone(), start: frame.timestamp, samples: Vec::new(), data: Vec::new() });
        }
        let seg = self.current.as_mut().unwrap();
        seg.samples.push(Sample { size: frame.data.len() as u32, duration: self.last_duration, key: frame.key });
        seg.data.extend_from_slice(&frame.data);
        self.last_timestamp = frame.timestamp;
        done
    }

    /// The segment in progress, at the end of a stream (its last frame keeps the
    /// duration of the one before).
    pub fn flush(&mut self) -> Option<Segment> {
        self.current.take()
    }
}
