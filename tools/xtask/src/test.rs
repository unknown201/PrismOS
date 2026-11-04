//! `cargo xtask test`: boot the image in QEMU with COM1 on a TCP port, drive the shell,
//! and check the replies. This is the Milestone 1 acceptance test.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PORT: u16 = 4555;

struct Case {
    command: &'static str,
    expect: &'static str,
}

const CASES: &[Case] = &[
    Case { command: "help", expect: "help            this text" },
    Case { command: "echo hello prism", expect: "\nhello prism" },
    Case { command: "uptime", expect: " s\r\n" },
    Case { command: "caps", expect: "slot  8: Endpoint" },
    Case { command: "fault", expect: "thread killed" },
];

pub fn run(qemu: &Path, code: &Path, vars: &Path, img: &Path, key: &Path) -> bool {
    let mut c = Command::new(qemu);
    c.args(["-machine", "q35", "-m", "512", "-smp", "2", "-cpu", "Nehalem"])
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,readonly=on,file={}", code.display()))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars.display()))
        .arg("-drive")
        .arg(format!("format=raw,file={},if=none,id=disk0", img.display()))
        .args(["-device", "virtio-blk-pci,drive=disk0"])
        .args(["-netdev", "user,id=net0"])
        .args(["-device", "virtio-net-pci,netdev=net0"])
        // The development cluster key, as a VM's host file.
        .arg("-fw_cfg")
        .arg(format!("name=opt/prism/pool-key,file={}", key.display()))
        .arg("-serial")
        .arg(format!("tcp:127.0.0.1:{PORT},server,nowait"))
        .args(["-display", "none", "-no-reboot"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut qemu = c.spawn().expect("launch qemu");

    let result = std::panic::catch_unwind(drive);
    let _ = qemu.kill();
    let _ = qemu.wait();
    result.unwrap_or_default()
}

fn connect() -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", PORT)) {
            s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            return s;
        }
        if Instant::now() > deadline {
            panic!("could not connect to QEMU serial port");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn pump(s: &mut TcpStream, buf: &mut Vec<u8>, dur: Duration) {
    let end = Instant::now() + dur;
    let mut tmp = [0u8; 4096];
    while Instant::now() < end {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => {}
        }
    }
}

fn wait_for(s: &mut TcpStream, buf: &mut Vec<u8>, needle: &str, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if String::from_utf8_lossy(buf).contains(needle) {
            return true;
        }
        pump(s, buf, Duration::from_millis(300));
    }
    false
}

fn drive() -> bool {
    let mut s = connect();
    let mut buf = Vec::new();
    if !wait_for(&mut s, &mut buf, "prism> ", Duration::from_secs(45)) {
        eprintln!("test: no shell prompt within 45 s\n{}", String::from_utf8_lossy(&buf));
        return false;
    }
    let mut all_ok = true;
    for case in CASES {
        let start = buf.len();
        s.write_all(case.command.as_bytes()).unwrap();
        s.write_all(b"\r").unwrap();
        let ok = wait_for_from(&mut s, &mut buf, start, case.expect, Duration::from_secs(5));
        println!("test: {:<18} {}", case.command, if ok { "ok" } else { "FAILED" });
        if !ok {
            all_ok = false;
            eprintln!("--- output since command ---\n{}", String::from_utf8_lossy(&buf[start..]));
        }
    }
    all_ok
}

fn wait_for_from(s: &mut TcpStream, buf: &mut Vec<u8>, from: usize, needle: &str, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if String::from_utf8_lossy(&buf[from..]).contains(needle) {
            return true;
        }
        pump(s, buf, Duration::from_millis(300));
    }
    false
}
