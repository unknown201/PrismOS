//! Camera recording without FFmpeg: RTP video payloads in, playable MP4 segments out
//! (docs/proposals/2026-11-14-native-recorder.md, stage R0). No I/O here: `recorderd`
//! feeds RTP packets from its RTSP connection and writes each finished segment to the
//! store; the host tests feed packets made from recorded clips.
//!
//! - [`rtp`]: the RTP header, and H.264 (RFC 6184) and H.265 (RFC 7798) payloads to NAL units.
//! - [`nal`]: what a NAL unit is (parameter set, key frame), and the few fields of a
//!   sequence parameter set a container needs (picture size, profile).
//! - [`segment`]: NAL units to frames to segments cut at key frames.
//! - [`mp4`]: a segment as an MP4 file with its index first.
//! - [`rtsp`]: the RTSP conversation as text and bytes (requests, replies, authentication, SDP).
//! - [`session`]: one camera's session from the first request to segments, without the socket.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod mp4;
pub mod nal;
pub mod rtp;
pub mod rtsp;
pub mod segment;
pub mod session;

/// The video codecs the house cameras send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    H264,
    H265,
}
