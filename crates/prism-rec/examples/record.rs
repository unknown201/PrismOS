//! Record a camera from this PC with the recorder's own code:
//!
//!     cargo run -p prism-rec --example record -- <rtsp url> <seconds> <directory> [segment seconds]
//!
//! The same `Session` that `recorderd` drives on PrismOS, here over a TCP stream: what a
//! camera really sends (its authentication, its session description, its packets) meets
//! the code before the service exists. Writes `segment-<n>.mp4` into the directory.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use prism_rec::mp4;
use prism_rec::session::Session;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: record <rtsp url> <seconds> <directory> [segment seconds]");
        std::process::exit(2);
    }
    let seconds: u64 = args[2].parse().expect("seconds");
    let mut session = Session::new(&args[1]).expect("an rtsp:// URL");
    if let Some(s) = args.get(4) {
        session.set_segment_seconds(s.parse().expect("segment seconds"));
    }
    std::fs::create_dir_all(&args[3]).expect("the directory");
    let mut stream = TcpStream::connect((session.host(), session.port())).expect("connect");
    stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut out = Vec::new();
    session.start(&mut out);
    stream.write_all(&out).unwrap();
    let (started, mut last_alive) = (Instant::now(), Instant::now());
    let (mut written, mut bytes) = (0, 0usize);
    let mut buffer = vec![0u8; 256 << 10];
    let save = |segment: prism_rec::segment::Segment, written: &mut usize| {
        let file = mp4::write(&segment).expect("a segment that can be written");
        let path = format!("{}/segment-{}.mp4", args[3], *written);
        std::fs::write(&path, &file).expect("write");
        println!("{path}: {} pictures, {:.2} s, {} bytes", segment.samples.len(), segment.ticks() as f64 / 90000.0, file.len());
        *written += 1;
    };
    while started.elapsed() < Duration::from_secs(seconds) {
        let n = match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => 0,
            Err(e) => panic!("read: {e}"),
        };
        bytes += n;
        let (mut out, mut segments) = (Vec::new(), Vec::new());
        if let Err(e) = session.received(&buffer[..n], &mut out, &mut segments) {
            eprintln!("the session failed: {}", e.0);
            std::process::exit(1);
        }
        if session.playing() && last_alive.elapsed().as_secs() >= session.keep_alive_every() as u64 {
            session.keep_alive(&mut out);
            last_alive = Instant::now();
        }
        stream.write_all(&out).unwrap();
        segments.into_iter().for_each(|s| save(s, &mut written));
    }
    let mut out = Vec::new();
    session.teardown(&mut out);
    let _ = stream.write_all(&out);
    if let Some(s) = session.finish() {
        save(s, &mut written);
    }
    let video = session.video().map(|v| format!("{:?} payload type {}", v.codec, v.payload_type)).unwrap_or_default();
    println!("{video}: {} packets ({} unusable), {bytes} bytes in {:.1} s, {written} segment(s); audio {} frame(s), {} unusable packet(s)", session.packets, session.bad_payloads, started.elapsed().as_secs_f64(), session.audio_frames, session.bad_audio);
}
