//! What a camera (or anyone on its network) can send must never panic the parser: gpud
//! runs it on every access unit of a stream (audit F8). Random bytes, every truncation of
//! a real-looking parameter set and slice, and single-byte changes of them go through every
//! entry point gpud and detect use; each may fail with an error, none may panic. Not a
//! fuzzer (no coverage feedback); a deterministic sweep that runs with `cargo test`.

use prism_h264::nvdec::{Picture, h264_pic_setup, sizes, slice_data};
use prism_h264::{Pps, SliceHeader, Sps, access_units, nal_units, rbsp, slice_pps_id, starts_picture};

/// A baseline SPS (640x480), its PPS and an IDR slice's first bytes, as a camera sends them.
const SPS: &[u8] = &[0x67, 0x42, 0xc0, 0x1e, 0xda, 0x02, 0x80, 0xf6, 0x84, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xf0, 0x3c, 0x58, 0xba, 0x80];
const PPS: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
const IDR: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x33, 0xff, 0xfe, 0xf6, 0xf0, 0xfe, 0x05, 0x36, 0x56, 0x04, 0x50, 0x96, 0x7b, 0x3f, 0x53, 0xe1];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Every entry point on one stream (Annex B) and on its units; returns nothing, may fail.
fn exercise(stream: &[u8]) {
    // The client's parser (it runs in the program that owns the stream, gpud parses
    // nothing): the stream as one unit, then each access unit after the reference
    // stream's parameter sets; every record it makes must pass gpud's check.
    let mut client = prism_h264::client::Stream::new();
    for unit in [stream.to_vec(), annex_b(&[SPS, PPS])].iter().chain(access_units(stream).into_iter().map(|r| stream[r].to_vec()).collect::<Vec<_>>().iter()) {
        if let Ok(Some(rec)) = client.unit(unit) {
            let mut buf = vec![0u8; rec.len()];
            assert_eq!(rec.write(&mut buf), Some(rec.len()));
            assert!(prism_h264::wire::check(&buf).is_ok(), "the client made a record gpud refuses: {:?}", prism_h264::wire::check(&buf).err());
        }
    }
    let _ = access_units(stream);
    let units = nal_units(stream);
    let mut sps: Option<Sps> = None;
    let mut pps: Option<Pps> = None;
    for n in &units {
        let _ = rbsp(n.bytes);
        let _ = starts_picture(n.bytes);
        let _ = slice_pps_id(n.bytes);
        match n.kind {
            7 => {
                if let Ok(s) = Sps::parse(n.bytes) {
                    let _ = s.size();
                    let _ = s.frame_height_in_mbs();
                    let _ = sizes(&s);
                    sps = Some(s);
                }
            }
            8 => {
                if let Some(s) = &sps
                    && let Ok(p) = Pps::parse(n.bytes, s.chroma_format_idc)
                {
                    pps = Some(p);
                }
            }
            1 | 5 => {
                if let (Some(s), Some(p)) = (&sps, &pps)
                    && let Ok(h) = SliceHeader::parse(n.bytes, s, p)
                {
                    let (data, offsets) = slice_data(&[n.bytes]);
                    let pic = Picture { stream_len: data.len() as u32, slice_count: offsets.len() as u32, pitch_luma: 640, pitch_chroma: 640, index: 0, reference: n.ref_idc != 0, field_order_cnt: [0, 0] };
                    let _ = h264_pic_setup(s, p, &h, &pic, &[]);
                }
            }
            _ => {}
        }
    }
}

fn annex_b(units: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for u in units {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(u);
    }
    out
}

fn no_panic(what: &str, stream: &[u8]) {
    let r = std::panic::catch_unwind(|| exercise(stream));
    assert!(r.is_ok(), "{what}: the parser panicked on {:02x?}", &stream[..stream.len().min(64)]);
}

#[test]
fn the_reference_stream_parses() {
    let stream = annex_b(&[SPS, PPS, IDR]);
    let units = nal_units(&stream);
    assert_eq!(units.len(), 3);
    let sps = Sps::parse(units[0].bytes).expect("the SPS");
    assert_eq!(sps.size(), (640, 480));
    Pps::parse(units[1].bytes, sps.chroma_format_idc).expect("the PPS");
    no_panic("reference", &stream);
}

#[test]
fn truncated_units_do_not_panic() {
    for (name, unit) in [("SPS", SPS), ("PPS", PPS), ("IDR", IDR)] {
        for len in 0..=unit.len() {
            let mut parts: Vec<&[u8]> = vec![SPS, PPS, IDR];
            let i = parts.iter().position(|p| std::ptr::eq(*p, unit)).unwrap();
            parts[i] = &unit[..len];
            no_panic(&format!("{name} cut to {len} bytes"), &annex_b(&parts));
        }
    }
}

#[test]
fn changed_bytes_do_not_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for (name, unit) in [("SPS", SPS), ("PPS", PPS), ("IDR", IDR)] {
        for at in 0..unit.len() {
            for _ in 0..24 {
                let mut changed = unit.to_vec();
                changed[at] = rng.next() as u8;
                let mut parts: Vec<Vec<u8>> = vec![SPS.to_vec(), PPS.to_vec(), IDR.to_vec()];
                let i = [SPS, PPS, IDR].iter().position(|p| std::ptr::eq(*p, unit)).unwrap();
                parts[i] = changed;
                let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
                no_panic(&format!("{name} byte {at} changed"), &annex_b(&refs));
            }
        }
    }
}

#[test]
fn random_streams_do_not_panic() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..3000 {
        let n = (rng.next() % 512) as usize;
        let mut stream = rng.bytes(n);
        // Start codes and unit types the parser acts on, sprinkled in.
        for _ in 0..(rng.next() % 6) {
            if stream.len() < 5 {
                break;
            }
            let at = (rng.next() as usize) % (stream.len() - 4);
            let kind = [0x67u8, 0x68, 0x65, 0x41, 0x06][(rng.next() % 5) as usize];
            stream[at..at + 4].copy_from_slice(&[0, 0, 1, kind]);
        }
        no_panic(&format!("random stream {round}"), &stream);
        // And random bodies after a valid SPS and PPS (the slice path).
        let n = (rng.next() % 64) as usize;
        let body = rng.bytes(n);
        let mut slice = vec![0x65u8];
        slice.extend_from_slice(&body);
        no_panic(&format!("random slice {round}"), &annex_b(&[SPS, PPS, &slice]));
    }
}
