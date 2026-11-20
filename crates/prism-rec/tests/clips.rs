//! The recorder's packet and file code against recordings of the house cameras.
//!
//! Each clip (20 s captured from a camera with `ffmpeg -c copy`, in `out/camera-bench/`,
//! not in the repository: they show the house) is turned into RTP packets here, the way a
//! camera sends them (single units, aggregation packets, fragments), fed through the
//! depacketizer, the frame assembler and the segmenter, and written as MP4 segments.
//! FFmpeg then decodes the segments and the original: the pictures must be the same, one
//! for one. Needs `ffmpeg` and `ffprobe` on the PATH; without the clips or the tools the
//! tests say so and pass.

use std::path::{Path, PathBuf};
use std::process::Command;

use prism_rec::rtp::{self, Depacketizer, Header};
use prism_rec::segment::{Assembler, Segment, Segmenter, TICKS_PER_SECOND};
use prism_rec::{Codec, mp4, nal};

fn clips_dir() -> PathBuf {
    std::env::var_os("PRISM_REC_CLIPS").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../out/camera-bench"))
}

fn tool(name: &str, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new(name).args(args).output().ok()?;
    if !out.status.success() {
        eprintln!("{name} {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        return None;
    }
    Some(out.stdout)
}

/// The NAL units of an Annex B byte stream (start codes removed).
fn annexb_units(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(k, &s)| {
            let mut end = starts.get(k + 1).map_or(data.len(), |n| n - 3);
            // A four-byte start code's first zero, and trailing zeros, are not the unit's.
            while end > s && data[end - 1] == 0 {
                end -= 1;
            }
            &data[s..end]
        })
        .collect()
}

/// RTP packets for one NAL unit as a camera would send it: whole when it fits, else in
/// fragments of `mtu` bytes.
fn packetize(codec: Codec, unit: &[u8], mtu: usize, out: &mut Vec<Vec<u8>>) {
    if unit.len() <= mtu {
        out.push(unit.to_vec());
        return;
    }
    let (header_len, chunks) = match codec {
        Codec::H264 => (1, unit[1..].chunks(mtu - 2)),
        Codec::H265 => (2, unit[2..].chunks(mtu - 3)),
    };
    let _ = header_len;
    let count = chunks.len();
    for (i, chunk) in chunks.enumerate() {
        let flags = if i == 0 { 0x80 } else if i + 1 == count { 0x40 } else { 0 };
        let mut p = Vec::with_capacity(chunk.len() + 3);
        match codec {
            Codec::H264 => {
                p.push(unit[0] & 0xe0 | 28);
                p.push(flags | unit[0] & 0x1f);
            }
            Codec::H265 => {
                p.push(unit[0] & 0x81 | 49 << 1);
                p.push(unit[1]);
                p.push(flags | unit[0] >> 1 & 0x3f);
            }
        }
        p.extend_from_slice(chunk);
        out.push(p);
    }
}

/// An aggregation packet holding `units` (parameter sets travel like this).
fn aggregate(codec: Codec, units: &[&[u8]]) -> Vec<u8> {
    let mut p = match codec {
        Codec::H264 => vec![units[0][0] & 0x60 | 24],
        Codec::H265 => vec![48 << 1, 1],
    };
    for u in units {
        p.extend_from_slice(&(u.len() as u16).to_be_bytes());
        p.extend_from_slice(u);
    }
    p
}

fn rtp_packet(sequence: u16, timestamp: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x80, 96 | if marker { 0x80 } else { 0 }];
    p.extend_from_slice(&sequence.to_be_bytes());
    p.extend_from_slice(&timestamp.to_be_bytes());
    p.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// The clip's access units as lists of NAL units (FFmpeg's parser finds the pictures).
fn access_units(clip: &Path, codec: Codec, work: &Path) -> Option<(Vec<u8>, Vec<usize>)> {
    let (bsf, format) = match codec {
        Codec::H264 => ("h264_mp4toannexb", "h264"),
        Codec::H265 => ("hevc_mp4toannexb", "hevc"),
    };
    let raw = work.join("raw.bin");
    tool("ffmpeg", &["-v", "error", "-y", "-i", clip.to_str()?, "-c", "copy", "-bsf:v", bsf, "-f", format, raw.to_str()?])?;
    let sizes = tool("ffprobe", &["-v", "error", "-f", format, "-show_entries", "packet=size", "-of", "csv=p=0", raw.to_str()?])?;
    let sizes: Vec<usize> = String::from_utf8_lossy(&sizes).lines().filter_map(|l| l.trim().trim_end_matches(',').parse().ok()).collect();
    Some((std::fs::read(raw).ok()?, sizes))
}

/// The hash of every decoded picture of a file, in order.
fn picture_hashes(file: &Path) -> Option<Vec<String>> {
    let out = tool("ffmpeg", &["-v", "error", "-i", file.to_str()?, "-map", "0:v:0", "-fps_mode", "passthrough", "-f", "framemd5", "-"])?;
    Some(String::from_utf8_lossy(&out).lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.rsplit(',').next().map(|h| h.trim().to_string())).collect())
}

struct Outcome {
    segments: Vec<Segment>,
    frames_in: usize,
    errors: usize,
}

/// Run a clip's access units through the whole path. `lose`: drop every packet whose
/// sequence number is a multiple of it (0: none).
fn record(codec: Codec, raw: &[u8], sizes: &[usize], frame_ticks: u32, target_seconds: u32, lose: u16) -> Outcome {
    let mut depacketizer = Depacketizer::new(codec);
    let mut assembler = Assembler::new(codec);
    let mut segmenter = Segmenter::new(codec);
    segmenter.target = target_seconds * TICKS_PER_SECOND;
    let mut segments = Vec::new();
    let (mut sequence, mut errors) = (0u16, 0);
    let mut at = 0;
    for (n, &size) in sizes.iter().enumerate() {
        let units = annexb_units(&raw[at..at + size]);
        at += size;
        let timestamp = 1_000_000u32.wrapping_add(n as u32 * frame_ticks);
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        // Leading parameter sets go out as one aggregation packet, as the cameras send them.
        let sets = units.iter().take_while(|u| !matches!(nal::kind(codec, u), nal::Kind::KeySlice | nal::Kind::Slice)).count();
        if sets >= 2 {
            payloads.push(aggregate(codec, &units[..sets]));
        } else {
            units[..sets].iter().for_each(|u| packetize(codec, u, 1400, &mut payloads));
        }
        units[sets..].iter().for_each(|u| packetize(codec, u, 1400, &mut payloads));
        let last = payloads.len().saturating_sub(1);
        for (i, payload) in payloads.iter().enumerate() {
            sequence = sequence.wrapping_add(1);
            if lose != 0 && sequence % lose == 0 {
                continue;
            }
            let packet = rtp_packet(sequence, timestamp, i == last, payload);
            let (header, body): (Header, &[u8]) = rtp::parse(&packet).expect("our own packet parses");
            let mut frames = Vec::new();
            if depacketizer.push(&header, body, |unit| frames.extend(assembler.push(header.timestamp, unit))).is_err() {
                errors += 1;
            }
            for frame in frames {
                segments.extend(segmenter.push(frame, &assembler.sets));
            }
        }
    }
    if let Some(frame) = assembler.flush() {
        segments.extend(segmenter.push(frame, &assembler.sets));
    }
    segments.extend(segmenter.flush());
    Outcome { segments, frames_in: sizes.len(), errors }
}

fn check_clip(name: &str, codec: Codec, width: u32, height: u32) {
    let clip = clips_dir().join(name);
    if !clip.exists() {
        eprintln!("skipped: no {} (capture the clips, see tools/bench_cameras.py)", clip.display());
        return;
    }
    let work = std::env::temp_dir().join(format!("prism-rec-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let Some((raw, sizes)) = access_units(&clip, codec, &work) else {
        eprintln!("skipped: ffmpeg or ffprobe is not available");
        return;
    };
    assert!(sizes.len() > 100, "{name}: {} access units", sizes.len());
    // 20 pictures a second, cut every 4 s: several segments from a 20 s clip.
    let outcome = record(codec, &raw, &sizes, TICKS_PER_SECOND / 20, 4, 0);
    assert_eq!(outcome.errors, 0);
    assert!(outcome.segments.len() >= 2, "{name}: {} segment(s)", outcome.segments.len());
    let frames: usize = outcome.segments.iter().map(|s| s.samples.len()).sum();
    assert_eq!(frames, outcome.frames_in, "{name}: every picture is in a segment");
    let mut hashes = Vec::new();
    for (i, segment) in outcome.segments.iter().enumerate() {
        assert!(segment.samples[0].key, "{name}: segment {i} starts at a key frame");
        if i + 1 < outcome.segments.len() {
            assert!(segment.ticks() >= 4 * TICKS_PER_SECOND as u64, "{name}: segment {i} is {} ticks", segment.ticks());
        }
        let bytes = mp4::write(segment).unwrap();
        // The index comes first.
        assert_eq!(&bytes[4..8], b"ftyp");
        let moov = u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize;
        assert_eq!(&bytes[moov + 4..moov + 8], b"moov");
        let file = work.join(format!("segment-{i}.mp4"));
        std::fs::write(&file, &bytes).unwrap();
        let probe = tool("ffprobe", &["-v", "error", "-select_streams", "v:0", "-count_frames", "-show_entries", "stream=codec_name,width,height,nb_read_frames:format=duration", "-of", "csv=p=0", file.to_str().unwrap()]).expect("ffprobe reads the segment");
        let probe = String::from_utf8_lossy(&probe).replace(['\r', '\n'], " ");
        let want = format!("{},{width},{height},{}", if codec == Codec::H264 { "h264" } else { "hevc" }, segment.samples.len());
        assert!(probe.contains(&want), "{name} segment {i}: ffprobe says {probe:?}, expected {want:?}");
        let seconds: f64 = probe.split_whitespace().last().unwrap().parse().unwrap();
        assert!((seconds - segment.ticks() as f64 / TICKS_PER_SECOND as f64).abs() < 0.01, "{name} segment {i}: {seconds} s");
        hashes.extend(picture_hashes(&file).expect("ffmpeg decodes the segment"));
    }
    let original = picture_hashes(&clip).unwrap();
    assert_eq!(hashes.len(), original.len(), "{name}: pictures decoded");
    assert!(hashes == original, "{name}: a decoded picture differs from the camera's");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn doorbell_sub_h264_640x480() {
    check_clip("doorbell_sub.mkv", Codec::H264, 640, 480);
}

#[test]
fn porch_sub_h264_1920x576() {
    check_clip("porch_sub.mkv", Codec::H264, 1920, 576);
}

#[test]
fn doorbell_main_h264_2560x1920() {
    check_clip("doorbell_main.mkv", Codec::H264, 2560, 1920);
}

#[test]
fn porch_main_hevc_5120x1552() {
    check_clip("porch_main.mkv", Codec::H265, 5120, 1552);
}

#[test]
fn lost_packets_cost_pictures_not_the_stream() {
    let clip = clips_dir().join("doorbell_main.mkv");
    if !clip.exists() {
        eprintln!("skipped: no {}", clip.display());
        return;
    }
    let work = std::env::temp_dir().join(format!("prism-rec-loss-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let Some((raw, sizes)) = access_units(&clip, Codec::H264, &work) else { return };
    // Every 1009th packet never arrives (a key frame of this stream is a hundred packets
    // or more: at one in 97 none would survive, and nothing could be recorded at all).
    let outcome = record(Codec::H264, &raw, &sizes, TICKS_PER_SECOND / 20, 4, 1009);
    assert!(outcome.errors > 0, "a fragment after a lost start is reported");
    assert!(!outcome.segments.is_empty());
    for (i, segment) in outcome.segments.iter().enumerate() {
        assert!(segment.samples[0].key);
        let file = work.join(format!("lossy-{i}.mp4"));
        std::fs::write(&file, mp4::write(segment).unwrap()).unwrap();
        // The file is well formed whatever is missing inside the pictures.
        let probe = tool("ffprobe", &["-v", "error", "-show_entries", "stream=codec_name,width,height", "-of", "csv=p=0", file.to_str().unwrap()]).expect("ffprobe reads it");
        assert!(String::from_utf8_lossy(&probe).contains("h264,2560,1920"));
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn rtp_headers() {
    // Version 2, an extension of one word, two bytes of padding.
    let mut p = vec![0x80 | 0x20 | 0x10, 0x80 | 96, 0x12, 0x34, 0, 0, 0x03, 0xe8, 0, 0, 0, 1];
    p.extend_from_slice(&[0xbe, 0xde, 0, 1, 9, 9, 9, 9]);
    p.extend_from_slice(&[0x65, 1, 2, 3]);
    p.extend_from_slice(&[0, 2]);
    let (h, body) = rtp::parse(&p).unwrap();
    assert_eq!((h.payload_type, h.marker, h.sequence, h.timestamp), (96, true, 0x1234, 1000));
    assert_eq!(body, &[0x65, 1, 2, 3]);
    assert!(rtp::parse(&[0x40; 12]).is_none(), "version 1");
    assert!(rtp::parse(&[0x80; 8]).is_none(), "too short");
}

#[test]
fn a_fragment_without_its_start_is_refused() {
    let mut d = Depacketizer::new(Codec::H264);
    let h = |sequence| Header { payload_type: 96, marker: false, sequence, timestamp: 0 };
    let mut got = Vec::new();
    // A middle fragment first: nothing to continue.
    assert_eq!(d.push(&h(1), &[0x7c, 0x05, 1, 2], |u| got.push(u.to_vec())), Err(rtp::Error::FragmentWithoutStart));
    // Start, then a gap, then the end: the unit is dropped, not delivered short.
    assert!(d.push(&h(2), &[0x7c, 0x85, 1, 2], |u| got.push(u.to_vec())).is_ok());
    assert_eq!(d.push(&h(4), &[0x7c, 0x45, 5, 6], |u| got.push(u.to_vec())), Err(rtp::Error::FragmentWithoutStart));
    assert!(got.is_empty());
    // A whole unit in three fragments.
    for (s, p) in [(5u16, vec![0x7c, 0x85, 1, 2]), (6, vec![0x7c, 0x05, 3]), (7, vec![0x7c, 0x45, 4])] {
        d.push(&h(s), &p, |u| got.push(u.to_vec())).unwrap();
    }
    assert_eq!(got, vec![vec![0x65, 1, 2, 3, 4]]);
}

#[test]
fn a_picture_as_a_decoder_takes_it() {
    let mut assembler = Assembler::new(Codec::H264);
    let (sps, pps, idr, p) = ([0x67u8, 1, 2, 3], [0x68u8, 9], [0x65u8, 0x88, 5, 5], [0x41u8, 0x9a, 7]);
    assert!(assembler.push(10, &sps).is_none());
    assert!(assembler.push(10, &pps).is_none());
    assert!(assembler.push(10, &idr).is_none());
    let key = assembler.push(20, &p).expect("the key picture ends when the next begins");
    let next = assembler.flush().expect("the second picture");
    // A key picture carries the parameter sets; the one after it does not.
    assert_eq!(key.annexb(&assembler.sets), [&[0, 0, 0, 1][..], &sps, &[0, 0, 0, 1], &pps, &[0, 0, 0, 1], &idr].concat());
    assert_eq!(next.annexb(&assembler.sets), [&[0, 0, 0, 1][..], &p].concat());
    assert!(key.key && !next.key);
}
