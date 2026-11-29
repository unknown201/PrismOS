//! The access units of a recorded stream (FFmpeg's count of its frames), when the clip is
//! there: `out/nvdec/clips` is not in the repository.
use prism_h264::{access_units, nal_units, starts_picture, NAL_IDR, NAL_SLICE};

#[test]
fn access_units_of_the_clips() {
    for (name, pictures) in [("p-baseline", 12), ("p-high", 12), ("b-high", 24), ("long-baseline", 300), ("cam-garage", 121)] {
        let Ok(stream) = std::fs::read(format!("../../out/nvdec/clips/{name}.h264")) else { continue };
        let units = access_units(&stream);
        assert_eq!(units.len(), pictures, "{name}");
        assert_eq!((units[0].start, units.last().unwrap().end), (nal_units(&stream)[0].offset, stream.len()), "{name}");
        for (i, u) in units.iter().enumerate() {
            let slices: Vec<_> = nal_units(&stream[u.clone()]).into_iter().filter(|n| n.kind == NAL_SLICE || n.kind == NAL_IDR).collect();
            assert!(!slices.is_empty() && starts_picture(slices[0].bytes) && slices[1..].iter().all(|s| !starts_picture(s.bytes)), "{name} unit {i}");
            assert!(i == 0 || units[i - 1].end == u.start, "{name} unit {i}");
        }
    }
}

/// Every picture of each clip through the client's parser: a record gpud accepts, whose
/// picture setup gpud's checks leave as the parser made it.
#[test]
fn records_of_the_clips() {
    use prism_h264::{client::Stream, nvdec, wire};
    for name in ["p-baseline", "p-high", "b-high", "long-baseline", "cam-garage"] {
        let Ok(stream) = std::fs::read(format!("../../out/nvdec/clips/{name}.h264")) else { continue };
        let mut s = Stream::new();
        let mut pictures = 0;
        for (i, u) in access_units(&stream).into_iter().enumerate() {
            let Some(r) = s.unit(&stream[u]).unwrap_or_else(|e| panic!("{name} unit {i}: {e}")) else { continue };
            let mut buf = vec![0u8; r.len()];
            r.write(&mut buf).unwrap();
            let c = wire::check(&buf).unwrap_or_else(|e| panic!("{name} unit {i}: {e}"));
            assert_eq!(&c.setup[..], &buf[wire::SETUP_AT..wire::SETUP_AT + nvdec::PIC_SETUP_BYTES], "{name} unit {i}");
            pictures += 1;
        }
        assert!(pictures > 0, "{name}");
    }
}
