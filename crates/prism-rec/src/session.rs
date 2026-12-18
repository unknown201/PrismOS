//! One camera's recording session, without the socket: the bytes to send, the bytes that
//! came, and the segments that come out. `recorderd` moves the bytes on PrismOS; the host
//! example (`examples/record.rs`) does it with a TCP stream against a real camera.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::rtp::{self, Depacketizer};
use crate::rtsp::{self, Challenge, Item, Response, Url, Video};
use crate::segment::{Assembler, Segment, Segmenter};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Describing,
    SettingUp,
    SettingUpAudio,
    Starting,
    Playing,
}

/// The request in flight (kept to send it again with credentials after a 401).
#[derive(Clone)]
struct Pending {
    method: &'static str,
    uri: String,
    headers: Vec<(&'static str, String)>,
    answered_challenge: bool,
}

pub struct Session {
    url: Url,
    state: State,
    cseq: u32,
    challenge: Option<Challenge>,
    /// Requests made with the current nonce.
    nonce_count: u32,
    pending: Option<Pending>,
    /// Where relative track URLs hang: the reply's `Content-Base`, or the request URL.
    base: String,
    session_id: String,
    timeout: u32,
    video: Option<Video>,
    audio: Option<rtsp::Audio>,
    /// AAC frames taken, and audio packets that were not what the camera described.
    pub audio_frames: u64,
    pub bad_audio: u64,
    incoming: Vec<u8>,
    depacketizer: Option<Depacketizer>,
    assembler: Option<Assembler>,
    segmenter: Option<Segmenter>,
    /// Packets whose payload could not be used (lost fragments' leftovers), for the log.
    pub bad_payloads: u64,
    pub packets: u64,
    /// Times the stream lost its framing mid-way and was found again (`resync`), and the
    /// bytes skipped to find it, for the log.
    pub resyncs: u64,
    pub skipped: u64,
    segment_seconds: u32,
    /// Whether segments are made (a stream that is only decoded makes none).
    pub record: bool,
    /// Some: every picture is also put here as it completes, as a decoder takes it
    /// (`Frame::annexb`), with whether it is a key picture. The caller drains it.
    pub pictures: Option<Vec<(bool, Vec<u8>)>>,
}

/// What a session cannot go on after. The connection is closed and made again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed(pub String);

impl Session {
    /// None: not an `rtsp://` URL.
    pub fn new(url: &str) -> Option<Session> {
        let url = rtsp::parse_url(url)?;
        Some(Session {
            base: url.request.clone(),
            url,
            state: State::Describing,
            cseq: 0,
            challenge: None,
            nonce_count: 0,
            pending: None,
            session_id: String::new(),
            timeout: 60,
            video: None,
            audio: None,
            audio_frames: 0,
            bad_audio: 0,
            incoming: Vec::new(),
            resyncs: 0,
            skipped: 0,
            depacketizer: None,
            assembler: None,
            segmenter: None,
            bad_payloads: 0,
            packets: 0,
            segment_seconds: 10,
            record: true,
            pictures: None,
        })
    }

    pub fn host(&self) -> &str {
        &self.url.host
    }

    pub fn port(&self) -> u16 {
        self.url.port
    }

    pub fn playing(&self) -> bool {
        self.state == State::Playing
    }

    /// The video track, once the camera has described it.
    pub fn video(&self) -> Option<&Video> {
        self.video.as_ref()
    }

    /// The AAC track being copied, when the camera sends one.
    pub fn audio(&self) -> Option<&rtsp::Audio> {
        self.audio.as_ref()
    }

    /// Seconds between keep-alives: half the timeout the camera gave, 5 at least.
    pub fn keep_alive_every(&self) -> u32 {
        (self.timeout / 2).max(5)
    }

    fn send(&mut self, method: &'static str, uri: String, headers: Vec<(&'static str, String)>, answered_challenge: bool, out: &mut Vec<u8>) {
        self.cseq += 1;
        let mut all: Vec<(&str, String)> = headers.iter().map(|(n, v)| (*n, v.clone())).collect();
        if let Some(challenge) = &self.challenge {
            self.nonce_count += 1;
            let client_nonce = format!("{:08x}", self.cseq.wrapping_mul(0x9e37_79b9));
            all.push(("Authorization", rtsp::authorization(challenge, &self.url.user, &self.url.password, method, &uri, self.nonce_count, &client_nonce)));
        }
        if !self.session_id.is_empty() {
            all.push(("Session", self.session_id.clone()));
        }
        let borrowed: Vec<(&str, &str)> = all.iter().map(|(n, v)| (*n, v.as_str())).collect();
        out.extend_from_slice(&rtsp::request(method, &uri, self.cseq, &borrowed));
        self.pending = Some(Pending { method, uri, headers, answered_challenge });
    }

    /// The first request, right after the connection is up.
    pub fn start(&mut self, out: &mut Vec<u8>) {
        self.state = State::Describing;
        self.send("DESCRIBE", self.url.request.clone(), alloc::vec![("Accept", String::from("application/sdp"))], false, out);
    }

    /// A keep-alive, while playing (`keep_alive_every` seconds apart). Its reply is skipped.
    pub fn keep_alive(&mut self, out: &mut Vec<u8>) {
        if self.state == State::Playing {
            let pending = self.pending.take();
            self.send("OPTIONS", self.base.clone(), Vec::new(), true, out);
            self.pending = pending;
        }
    }

    /// The goodbye before closing a session that is up.
    pub fn teardown(&mut self, out: &mut Vec<u8>) {
        if !self.session_id.is_empty() {
            self.send("TEARDOWN", self.base.clone(), Vec::new(), true, out);
        }
    }

    /// Bytes from the connection. Requests to answer with go to `out`, finished segments
    /// to `segments`.
    pub fn received(&mut self, data: &[u8], out: &mut Vec<u8>, segments: &mut Vec<Segment>) -> Result<(), Failed> {
        self.incoming.extend_from_slice(data);
        let mut at = 0;
        loop {
            match rtsp::next_item(&self.incoming[at..]) {
                Ok(Some((item, used))) => {
                    match item {
                        Item::Data { channel, payload } => {
                            let range = at + payload.start..at + payload.end;
                            if channel == 0 {
                                self.packet(range, segments);
                            } else if channel == 2 {
                                self.audio_packet(range);
                            }
                        }
                        Item::Response(r) => self.reply(r, out)?,
                        Item::Request => {}
                    }
                    at += used;
                }
                Ok(None) => break,
                Err(_) if self.state == State::Playing => {
                    // Mid-stream, the framing was lost: some cameras cut an interleaved
                    // packet short when the connection's window is full (the porch
                    // camera, ~5,000 times in a week of sessions ended and begun again).
                    // Skip to the next point the stream is whole again; the depacketizer
                    // sees the sequence gap and drops the unit it broke.
                    match resync(&self.incoming[at + 1..]) {
                        Some(skip) => {
                            self.resyncs += 1;
                            self.skipped += 1 + skip as u64;
                            at += 1 + skip;
                        }
                        None => {
                            // No point found yet: keep the tail, which may be its start.
                            let keep = self.incoming.len().saturating_sub(at).min(RESYNC_TAIL);
                            let drop = self.incoming.len() - at - keep;
                            self.skipped += drop as u64;
                            at += drop;
                            if self.skipped > RESYNC_GIVE_UP && self.resyncs == 0 {
                                return Err(Failed(String::from("the camera's stream lost its framing and did not find it again")));
                            }
                            break;
                        }
                    }
                }
                Err(_) => {
                    // The first bytes, as hex and printable text (what the camera sent: a
                    // reply's start or binary data, never the URL we were given).
                    let head = &self.incoming[at..self.incoming.len().min(at + 24)];
                    let hex: String = head.iter().map(|b| alloc::format!("{b:02x}")).collect();
                    let text: String = head.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
                    return Err(Failed(alloc::format!("the camera sent what is neither RTSP nor a packet ({} bytes in, at {at}: {hex} {text:?})", self.incoming.len())));
                }
            }
        }
        self.incoming.drain(..at);
        Ok(())
    }

    fn packet(&mut self, range: core::ops::Range<usize>, segments: &mut Vec<Segment>) {
        let (Some(depacketizer), Some(assembler), Some(segmenter), Some(video)) = (&mut self.depacketizer, &mut self.assembler, &mut self.segmenter, &self.video) else { return };
        let Some((header, payload)) = rtp::parse(&self.incoming[range]) else {
            self.bad_payloads += 1;
            return;
        };
        if header.payload_type != video.payload_type {
            return;
        }
        self.packets += 1;
        let mut frames = Vec::new();
        if depacketizer.push(&header, payload, |unit| frames.extend(assembler.push(header.timestamp, unit))).is_err() {
            self.bad_payloads += 1;
        }
        for frame in frames {
            if let Some(pictures) = &mut self.pictures {
                pictures.push((frame.key, frame.annexb(&assembler.sets)));
            }
            if self.record {
                segments.extend(segmenter.push(frame, &assembler.sets));
            }
        }
    }

    fn audio_packet(&mut self, range: core::ops::Range<usize>) {
        let (Some(audio), Some(segmenter)) = (&self.audio, &mut self.segmenter) else { return };
        let Some((header, payload)) = rtp::parse(&self.incoming[range]) else {
            self.bad_audio += 1;
            return;
        };
        if header.payload_type != audio.payload_type {
            return;
        }
        let mut frames = 0;
        let taken = rtp::aac_frames(payload, audio.size_bits, audio.index_bits, |frame| {
            segmenter.push_audio(frame);
            frames += 1;
        });
        if taken.is_err() {
            self.bad_audio += 1;
        }
        self.audio_frames += frames;
    }

    fn play(&mut self, out: &mut Vec<u8>) {
        self.state = State::Starting;
        self.send("PLAY", self.base.clone(), alloc::vec![("Range", String::from("npt=0.000-"))], true, out);
    }

    fn reply(&mut self, r: Response, out: &mut Vec<u8>) -> Result<(), Failed> {
        // While playing, the only replies are to keep-alives.
        if self.state == State::Playing {
            return Ok(());
        }
        let Some(pending) = self.pending.take() else { return Ok(()) };
        if r.status == 401 {
            // Digest when offered (the password does not travel), Basic otherwise.
            let offered: Vec<Challenge> = r.headers_named("WWW-Authenticate").filter_map(rtsp::parse_challenge).collect();
            let challenge = offered.iter().find(|c| matches!(c, Challenge::Digest { .. })).or(offered.first()).cloned();
            return match challenge {
                Some(c) if !pending.answered_challenge && !self.url.user.is_empty() => {
                    self.challenge = Some(c);
                    self.nonce_count = 0;
                    self.send(pending.method, pending.uri, pending.headers, true, out);
                    Ok(())
                }
                Some(_) => Err(Failed(String::from("the camera refused the user name and password"))),
                None => Err(Failed(String::from("the camera asks for an authentication this recorder does not speak"))),
            };
        }
        if r.status != 200 && self.state == State::SettingUpAudio {
            // The pictures are the recording: a camera that will not set its sound up
            // is recorded without it.
            self.audio = None;
            if let Some(s) = &mut self.segmenter {
                s.audio = None;
            }
            self.play(out);
            return Ok(());
        }
        if r.status != 200 {
            return Err(Failed(format!("{} answered {}", pending.method, r.status)));
        }
        match self.state {
            State::Describing => {
                let sdp = core::str::from_utf8(&r.body).map_err(|_| Failed(String::from("the session description is not text")))?;
                let video = rtsp::parse_sdp(sdp).ok_or_else(|| Failed(String::from("no H.264 or H.265 video track in the session description")))?;
                if let Some(base) = r.header("Content-Base").or(r.header("Content-Location")) {
                    self.base = base.to_string();
                }
                let mut assembler = Assembler::new(video.codec);
                for set in &video.parameter_sets {
                    assembler.sets.take(video.codec, set);
                }
                self.depacketizer = Some(Depacketizer::new(video.codec));
                let mut segmenter = Segmenter::new(video.codec);
                segmenter.target = self.segment_seconds * crate::segment::TICKS_PER_SECOND;
                self.audio = rtsp::parse_sdp_audio(sdp);
                segmenter.audio = self.audio.as_ref().map(|a| a.track.clone());
                self.segmenter = Some(segmenter);
                self.assembler = Some(assembler);
                let track = rtsp::track_url(&self.base, &video.control);
                self.video = Some(video);
                self.state = State::SettingUp;
                self.send("SETUP", track, alloc::vec![("Transport", String::from("RTP/AVP/TCP;unicast;interleaved=0-1"))], true, out);
            }
            State::SettingUp => {
                let (id, timeout) = rtsp::parse_session(r.header("Session").ok_or_else(|| Failed(String::from("SETUP gave no session")))?);
                self.session_id = id;
                self.timeout = timeout;
                match self.audio.as_ref().map(|a| rtsp::track_url(&self.base, &a.control)) {
                    Some(track) => {
                        self.state = State::SettingUpAudio;
                        self.send("SETUP", track, alloc::vec![("Transport", String::from("RTP/AVP/TCP;unicast;interleaved=2-3"))], true, out);
                    }
                    None => self.play(out),
                }
            }
            State::SettingUpAudio => self.play(out),
            State::Starting => self.state = State::Playing,
            State::Playing => {}
        }
        Ok(())
    }

    /// The connection is gone: the segment in progress, cut at its last whole frame.
    pub fn finish(&mut self) -> Option<Segment> {
        let (assembler, segmenter) = (self.assembler.as_mut()?, self.segmenter.as_mut()?);
        let mut done = None;
        if let Some(frame) = assembler.flush() {
            done = segmenter.push(frame, &assembler.sets);
        }
        // The last frame may itself have ended a segment: that one is the recording; a
        // one-frame remainder is not worth a file.
        done.or_else(|| segmenter.flush())
    }

    /// The segment length to cut at, in seconds (10 unless set).
    pub fn set_segment_seconds(&mut self, seconds: u32) {
        self.segment_seconds = seconds;
        if let Some(s) = &mut self.segmenter {
            s.target = seconds * crate::segment::TICKS_PER_SECOND;
        }
    }
}

/// Bytes kept, while looking for the framing again, that may be the start of what is next.
const RESYNC_TAIL: usize = 8;
/// Bytes skipped without the framing found even once: the session is given up.
const RESYNC_GIVE_UP: u64 = 4 << 20;

/// Where in `buffer` the stream is whole again: an interleaved packet (`$`, a channel of
/// this session's four, a length up to 64 KiB less its header) followed, if its end is
/// there, by another `$` or the start of an RTSP message; or `RTSP/1.0 ` itself. None:
/// no such point in what has come.
fn resync(buffer: &[u8]) -> Option<usize> {
    for p in 0..buffer.len() {
        match buffer[p] {
            b'$' if buffer.len() >= p + 4 && buffer[p + 1] < 4 => {
                let n = u16::from_be_bytes([buffer[p + 2], buffer[p + 3]]) as usize;
                if n < 12 && buffer[p + 1] % 2 == 0 {
                    continue; // an RTP packet is never shorter than its header
                }
                match buffer.get(p + 4 + n) {
                    Some(b'$') | Some(b'R') => return Some(p),
                    Some(_) => continue,
                    // Its end has not come: take it if it looks like RTP version 2.
                    None if buffer[p + 1] % 2 == 1 || buffer.get(p + 4).is_some_and(|b| b >> 6 == 2) => return Some(p),
                    None => continue,
                }
            }
            b'R' if buffer[p..].starts_with(b"RTSP/1.0 ") => return Some(p),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod resync_tests {
    use super::resync;

    #[test]
    fn finds_the_next_whole_packet() {
        let mut b = alloc::vec![0x7b, 0xae, 0x24, 0x09, 0x10];
        // `$` with channel 9 is not ours; then a real packet of 12 bytes and the next `$`.
        b.extend_from_slice(&[b'$', 0, 0, 12, 0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, b'$']);
        assert_eq!(resync(&b), Some(5));
        assert_eq!(resync(&[1, 2, 3]), None);
        assert_eq!(resync(b"xxRTSP/1.0 200 OK\r\n"), Some(2));
    }
}
