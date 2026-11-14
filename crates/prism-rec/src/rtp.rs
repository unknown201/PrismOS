//! RTP packets to NAL units.

use alloc::vec::Vec;

use crate::Codec;

/// The fixed part of an RTP packet's header that a receiver of one video stream uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub payload_type: u8,
    pub marker: bool,
    pub sequence: u16,
    pub timestamp: u32,
}

/// Split an RTP packet into its header and payload (CSRC list, header extension and
/// padding removed). None: not RTP version 2, or shorter than it says.
pub fn parse(packet: &[u8]) -> Option<(Header, &[u8])> {
    if packet.len() < 12 || packet[0] >> 6 != 2 {
        return None;
    }
    let (padding, extension, csrcs) = (packet[0] & 0x20 != 0, packet[0] & 0x10 != 0, (packet[0] & 0x0f) as usize);
    let header = Header {
        payload_type: packet[1] & 0x7f,
        marker: packet[1] & 0x80 != 0,
        sequence: u16::from_be_bytes([packet[2], packet[3]]),
        timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
    };
    let mut start = 12 + 4 * csrcs;
    if extension {
        let words = u16::from_be_bytes([*packet.get(start + 2)?, *packet.get(start + 3)?]) as usize;
        start += 4 + 4 * words;
    }
    let mut end = packet.len();
    if padding {
        let pad = *packet.last()? as usize;
        if pad == 0 || pad > end.saturating_sub(start) {
            return None;
        }
        end -= pad;
    }
    (start <= end).then(|| (header, &packet[start..end]))
}

/// What went wrong with a payload. The stream goes on: the NAL unit in progress is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than its type needs.
    Truncated,
    /// A fragment that continues a unit whose start never arrived (a lost packet).
    FragmentWithoutStart,
    /// A payload type this receiver does not handle (interleaved modes, PACI).
    Unsupported(u8),
}

/// One stream's payloads to NAL units (without start codes or lengths), in order.
pub struct Depacketizer {
    codec: Codec,
    /// A fragmented unit being put together (its rebuilt header first).
    fragment: Vec<u8>,
    in_fragment: bool,
    last_sequence: Option<u16>,
}

impl Depacketizer {
    pub fn new(codec: Codec) -> Depacketizer {
        Depacketizer { codec, fragment: Vec::new(), in_fragment: false, last_sequence: None }
    }

    /// Feed one packet's payload; `emit` gets each NAL unit it completes. A gap in the
    /// sequence numbers drops a fragmented unit in progress (its bytes would be wrong).
    pub fn push(&mut self, header: &Header, payload: &[u8], mut emit: impl FnMut(&[u8])) -> Result<(), Error> {
        if let Some(last) = self.last_sequence
            && header.sequence != last.wrapping_add(1)
        {
            self.in_fragment = false;
        }
        self.last_sequence = Some(header.sequence);
        match self.codec {
            Codec::H264 => self.push_h264(payload, &mut emit),
            Codec::H265 => self.push_h265(payload, &mut emit),
        }
    }

    fn push_h264(&mut self, p: &[u8], emit: &mut impl FnMut(&[u8])) -> Result<(), Error> {
        let first = *p.first().ok_or(Error::Truncated)?;
        match first & 0x1f {
            1..=23 => emit(p),
            // STAP-A: 16-bit sizes, each followed by a unit.
            24 => aggregate(&p[1..], emit)?,
            // FU-A: indicator, header (start, end, type), fragment.
            28 => {
                let fu = *p.get(1).ok_or(Error::Truncated)?;
                let (start, end) = (fu & 0x80 != 0, fu & 0x40 != 0);
                if start {
                    self.fragment.clear();
                    self.fragment.push(first & 0xe0 | fu & 0x1f);
                    self.in_fragment = true;
                } else if !self.in_fragment {
                    return Err(Error::FragmentWithoutStart);
                }
                self.fragment.extend_from_slice(&p[2..]);
                if end {
                    self.in_fragment = false;
                    emit(&self.fragment);
                }
            }
            other => return Err(Error::Unsupported(other)),
        }
        Ok(())
    }

    fn push_h265(&mut self, p: &[u8], emit: &mut impl FnMut(&[u8])) -> Result<(), Error> {
        if p.len() < 2 {
            return Err(Error::Truncated);
        }
        match p[0] >> 1 & 0x3f {
            // AP: 16-bit sizes, each followed by a unit.
            48 => aggregate(&p[2..], emit)?,
            // FU: two-byte payload header, FU header (start, end, type), fragment.
            49 => {
                let fu = *p.get(2).ok_or(Error::Truncated)?;
                let (start, end) = (fu & 0x80 != 0, fu & 0x40 != 0);
                if start {
                    self.fragment.clear();
                    self.fragment.push(p[0] & 0x81 | (fu & 0x3f) << 1);
                    self.fragment.push(p[1]);
                    self.in_fragment = true;
                } else if !self.in_fragment {
                    return Err(Error::FragmentWithoutStart);
                }
                self.fragment.extend_from_slice(&p[3..]);
                if end {
                    self.in_fragment = false;
                    emit(&self.fragment);
                }
            }
            50 => return Err(Error::Unsupported(50)),
            _ => emit(p),
        }
        Ok(())
    }
}

/// An aggregation packet's units: a 16-bit size before each.
fn aggregate(mut p: &[u8], emit: &mut impl FnMut(&[u8])) -> Result<(), Error> {
    while !p.is_empty() {
        if p.len() < 2 {
            return Err(Error::Truncated);
        }
        let n = u16::from_be_bytes([p[0], p[1]]) as usize;
        if n == 0 || p.len() < 2 + n {
            return Err(Error::Truncated);
        }
        emit(&p[2..2 + n]);
        p = &p[2 + n..];
    }
    Ok(())
}

/// The AAC frames of one RTP payload (RFC 3640: the access unit headers' length in bits,
/// one header per frame with its size in the first `size_bits`, then the frames). A frame
/// that does not fit its packet (a fragment: cameras' frames are far smaller than a
/// packet) ends the payload. Err: not such a payload.
pub fn aac_frames(payload: &[u8], size_bits: u8, index_bits: u8, mut frame: impl FnMut(&[u8])) -> Result<(), ()> {
    let header_bits = usize::from(size_bits) + usize::from(index_bits);
    if payload.len() < 2 || size_bits == 0 || size_bits > 16 || header_bits > 24 {
        return Err(());
    }
    let headers_bits = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    let headers = payload.get(2..2 + headers_bits.div_ceil(8)).ok_or(())?;
    let mut data = &payload[2 + headers.len()..];
    for n in 0..headers_bits / header_bits {
        let mut size = 0usize;
        for bit in n * header_bits..n * header_bits + usize::from(size_bits) {
            size = size << 1 | usize::from(headers[bit / 8] >> (7 - bit % 8) & 1);
        }
        if size == 0 || size > data.len() {
            return if n == 0 { Err(()) } else { Ok(()) };
        }
        frame(&data[..size]);
        data = &data[size..];
    }
    Ok(())
}
