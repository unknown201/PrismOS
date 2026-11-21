//! gpud's check of a client's picture record (audit F8): a hostile client may send any
//! bytes; gpud must refuse every size, count and index out of range and must never hand
//! the engine a picture setup that addresses memory with the client's values.

use prism_h264::client::Stream;
use prism_h264::nvdec;
use prism_h264::wire::{self, check};

const SPS: &[u8] = &[0x67, 0x42, 0xc0, 0x1e, 0xda, 0x02, 0x80, 0xf6, 0x84, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xf0, 0x3c, 0x58, 0xba, 0x80];
const PPS: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
const IDR: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x33, 0xff, 0xfe, 0xf6, 0xf0, 0xfe, 0x05, 0x36, 0x56, 0x04, 0x50, 0x96, 0x7b, 0x3f, 0x53, 0xe1];

fn annex_b(units: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for u in units {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(u);
    }
    out
}

/// A good record, as the client makes it for the reference stream's IDR picture.
fn good() -> Vec<u8> {
    let mut s = Stream::new();
    let rec = s.unit(&annex_b(&[SPS, PPS, IDR])).expect("parses").expect("a picture");
    let mut buf = vec![0u8; rec.len()];
    rec.write(&mut buf).unwrap();
    buf
}

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn get(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

#[test]
fn a_good_record_passes() {
    let rec = good();
    let c = check(&rec).expect("the client's record is good");
    assert_eq!((c.width_mbs, c.height_mbs), (40, 30));
    assert!(c.surfaces >= 2 && (c.target as usize) < c.surfaces);
}

#[test]
fn every_header_field_out_of_range_is_refused() {
    let base = good();
    // (offset, hostile values)
    let cases: &[(usize, &[u32])] = &[
        (0, &[0, 0x3244_564e + 1]),                 // magic
        (4, &[0, wire::MAX_MBS + 1, u32::MAX]),     // width in macroblocks
        (8, &[0, wire::MAX_MBS + 1, u32::MAX]),     // height
        (12, &[0, 1, 18, u32::MAX]),                // surfaces
        (16, &[17, 18, u32::MAX]),                  // target (at or past the surfaces)
        (20, &[0, 3, 641, u32::MAX]),               // shown width
        (24, &[0, 3, 481, u32::MAX]),               // shown height
        (28, &[1, 2, u32::MAX]),                    // crop left (odd, or outside)
        (32, &[1, 2, u32::MAX]),                    // crop top
        (36, &[0, 2, 1024, u32::MAX]),              // slice count
        (40, &[0, 1, 15, 1 << 30, u32::MAX]),       // stream length
    ];
    for &(at, values) in cases {
        for &v in values {
            let mut rec = base.clone();
            put(&mut rec, at, v);
            assert!(check(&rec).is_err(), "header field at {at} = {v:#x} was accepted");
        }
    }
}

#[test]
fn reference_entries_out_of_range_are_refused() {
    let base = good();
    let surfaces = get(&base, 12);
    for entry in 0..16 {
        for word in [surfaces, 0x7F, (surfaces) << 7, 0x1F << 7] {
            let mut rec = base.clone();
            put(&mut rec, wire::SETUP_AT + nvdec::DPB + entry * 16, word);
            assert!(check(&rec).is_err(), "reference entry {entry} = {word:#x} was accepted");
        }
    }
}

#[test]
fn offsets_and_end_sequence_are_checked() {
    let base = good();
    let slices = get(&base, 36) as usize;
    // An offset outside the stream, out of order, a missing end sequence.
    for (i, v) in [(0, 1u32), (slices, 0), (slices, u32::MAX)] {
        let mut rec = base.clone();
        put(&mut rec, wire::OFFSETS_AT + i * 4, v);
        assert!(check(&rec).is_err(), "offset {i} = {v:#x} was accepted");
    }
    let mut rec = base.clone();
    let end = rec.len() - 1;
    rec[end] ^= 0xFF;
    assert!(check(&rec).is_err(), "a record without its end sequence was accepted");
}

#[test]
fn every_truncation_is_refused_and_nothing_panics() {
    let base = good();
    for n in 0..base.len() {
        assert!(check(&base[..n]).is_err(), "a record cut to {n} bytes was accepted");
    }
}

#[test]
fn what_addresses_memory_is_gpuds_value() {
    let mut rec = good();
    // A client writes huge pitches, sizes and indexes into the setup itself.
    for at in [nvdec::STREAM_LEN, nvdec::SLICE_COUNT, nvdec::MBHIST_BUFFER_SIZE, nvdec::PIC_WIDTH_IN_MBS, nvdec::FRAME_HEIGHT_IN_MBS, nvdec::PITCH_LUMA, nvdec::PITCH_CHROMA, nvdec::HIST_BUFFER_SIZE, nvdec::FLAGS_A, nvdec::FLAGS_B] {
        put(&mut rec, wire::SETUP_AT + at, u32::MAX);
    }
    let c = check(&rec).expect("a setup's own values are overwritten, not refused");
    let s = &c.setup;
    assert_eq!(get(s, nvdec::PIC_WIDTH_IN_MBS), 40);
    assert_eq!(get(s, nvdec::FRAME_HEIGHT_IN_MBS), 30);
    assert_eq!(get(s, nvdec::PITCH_LUMA), c.luma().pitch() as u32);
    assert_eq!(get(s, nvdec::STREAM_LEN), c.data.len() as u32);
    assert_eq!(get(s, nvdec::SLICE_COUNT), c.offsets.len() as u32 - 1);
    assert_eq!(get(s, nvdec::FLAGS_B) >> 2 & 0x7F, c.target as u32);
    assert_eq!(get(s, nvdec::FLAGS_B) >> 9 & 0x1F, c.target as u32);
    assert_eq!(get(s, nvdec::FLAGS_A) & (1 | 1 << 5 | 1 << 6 | 1 << 7), 0, "field or MBAFF bits left set");
    assert_eq!(get(s, nvdec::FLAGS_A) >> 12 & 3, 1, "not 4:2:0");
}

#[test]
fn random_records_never_panic() {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let base = good();
    for _ in 0..20_000 {
        let mut rec = base.clone();
        for _ in 0..4 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let at = (x as usize) % rec.len();
            rec[at] = (x >> 32) as u8;
        }
        let _ = std::panic::catch_unwind(|| check(&rec).map(|c| c.data.len())).expect("check panicked");
    }
}

/// On a genuine stream gpud's overwrites change nothing: the setup it hands the engine is
/// the one the parser made, byte for byte (what gpud decoded when it parsed the stream).
#[test]
fn gpuds_values_agree_with_the_parser() {
    let rec = good();
    let c = check(&rec).unwrap();
    assert_eq!(&c.setup[..], &rec[wire::SETUP_AT..wire::SETUP_AT + nvdec::PIC_SETUP_BYTES]);
    // And for each picture of a longer stream: the IDR again and again (each restarts the
    // references, so the target and POC follow the client's DPB).
    let mut s = Stream::new();
    for i in 0..40 {
        let unit = if i == 0 { annex_b(&[SPS, PPS, IDR]) } else { annex_b(&[IDR]) };
        let Some(r) = s.unit(&unit).unwrap() else { continue };
        let mut buf = vec![0u8; r.len()];
        r.write(&mut buf).unwrap();
        let c = check(&buf).unwrap_or_else(|e| panic!("picture {i}: {e}"));
        assert_eq!(&c.setup[..], &buf[wire::SETUP_AT..wire::SETUP_AT + nvdec::PIC_SETUP_BYTES], "picture {i}");
    }
}

/// gpud keeps no stream state a record could corrupt: a hostile client's records, refused
/// or not, between one good client's pictures leave what is checked of those the same.
#[test]
fn hostile_records_do_not_disturb_another_session() {
    let base = good();
    let expected = check(&base).unwrap().setup;
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for round in 0..2000 {
        let mut bad = base.clone();
        for _ in 0..1 + round % 8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = (seed >> 8) as usize % bad.len();
            bad[at] = seed as u8;
        }
        if round % 3 == 0 {
            bad.truncate((seed >> 20) as usize % bad.len());
        }
        let _ = check(&bad);
        assert_eq!(check(&base).unwrap().setup, expected, "round {round}");
    }
}
