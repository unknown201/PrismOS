//! The codec against a real SMB2 server: `tools/smb_server.py` (the share fixture the
//! QEMU benchmarks use), started on a free port for each test. Covers what the unit tests
//! cannot: that the encoders and decoders agree with a server end to end, and that a
//! named user's NTLMv2 response is accepted (and a wrong password refused).
//!
//! `cargo test -p prism-smb --test fixture -- --ignored --nocapture host_throughput`
//! prints the codec's host-side read/write rates against the fixture (no QEMU, no netd):
//! the ceiling the in-guest numbers are compared with.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use prism_smb::{Credentials, Error, FileId, Session, access, status};

struct Fixture {
    child: Child,
    port: u16,
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn python() -> String {
    std::env::var("PYTHON").unwrap_or_else(|_| if cfg!(windows) { "python".into() } else { "python3".into() })
}

fn fixture(name: &str, user: &[&str]) -> Fixture {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let root = std::env::temp_dir().join(format!("prism-smb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("dir/sub")).unwrap();
    std::fs::write(root.join("dir/hello.txt"), b"hello over smb\n").unwrap();
    let mut cmd = Command::new(python());
    cmd.arg(repo().join("tools/smb_server.py")).arg(&root).args(["--port", &port.to_string(), "--share", "bench"]).args(user);
    let child = cmd.stdout(Stdio::null()).spawn().expect("python for tools/smb_server.py");
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "smb_server.py did not listen");
        std::thread::sleep(Duration::from_millis(50));
    }
    Fixture { child, port, root }
}

/// A blocking transport for `Session`, as sharefsd's is over netd.
struct Client {
    tcp: TcpStream,
    s: Session,
}

impl Client {
    fn exchange<T>(&mut self, req: prism_smb::Result<Vec<u8>>, mut on: impl FnMut(&mut Session, &[u8]) -> prism_smb::Result<T>) -> prism_smb::Result<T> {
        self.tcp.write_all(&req?).unwrap();
        loop {
            let mut head = [0u8; 4];
            self.tcp.read_exact(&mut head).unwrap();
            let mut body = vec![0u8; prism_smb::frame_len(&head).unwrap()];
            self.tcp.read_exact(&mut body).unwrap();
            match on(&mut self.s, &body) {
                Err(Error::Status(status::PENDING)) => continue,
                r => return r,
            }
        }
    }

    fn connect(port: u16, creds: &Credentials) -> prism_smb::Result<Client> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut c = Client { tcp, s: Session::new([7; 16]) };
        let r = c.s.negotiate_request();
        c.exchange(r, |s, b| s.on_negotiate(b).map(|_| ()))?;
        let r = c.s.session_setup_request();
        let auth = c.exchange(r, |s, b| s.session_setup_finish(b, creds, [3; 8], prism_smb::unix_to_filetime(1_763_000_000, 0)))?;
        c.exchange(Ok(auth), |s, b| s.on_session_setup(b))?;
        let r = c.s.tree_connect_request("127.0.0.1", "bench");
        c.exchange(r, |s, b| s.on_tree_connect(b))?;
        Ok(c)
    }

    fn open(&mut self, path: &str, desired: u32, disposition: u32, options: u32) -> prism_smb::Result<prism_smb::Opened> {
        let r = self.s.create_request(path, desired, access::ATTR_NORMAL, access::SHARE_ALL, disposition, options);
        self.exchange(r, |s, b| s.on_create(b))
    }

    fn close(&mut self, id: FileId) {
        let r = self.s.close_request(id);
        self.exchange(r, |s, b| s.on_close(b)).unwrap();
    }

    fn read(&mut self, id: FileId, off: u64, len: u32) -> Vec<u8> {
        let r = self.s.read_request(id, off, len);
        self.exchange(r, |s, b| s.on_read(b)).unwrap()
    }

    fn write(&mut self, id: FileId, off: u64, data: &[u8]) -> u32 {
        let r = self.s.write_request(id, off, data);
        self.exchange(r, |s, b| s.on_write(b)).unwrap()
    }

    fn list(&mut self, path: &str) -> Vec<String> {
        let o = self.open(path, access::LIST, access::OPEN, access::OPT_DIRECTORY_FILE).unwrap();
        let mut names = Vec::new();
        let mut restart = true;
        loop {
            let r = self.s.query_directory_request(o.id, restart);
            restart = false;
            match self.exchange(r, |s, b| s.on_query_directory(b)).unwrap() {
                Some(page) => names.extend(page.into_iter().map(|e| e.name)),
                None => break,
            }
        }
        self.close(o.id);
        names.retain(|n| n != "." && n != "..");
        names.sort();
        names
    }
}

fn guest() -> Credentials {
    Credentials { workstation: "prismos".into(), ..Default::default() }
}

/// FileFsFullSizeInformation reports the disk the share's root is on (what `statfs` on a
/// share mount answers), not a made-up or local size.
#[test]
fn volume_size() {
    let f = fixture("statfs", &[]);
    let mut c = Client::connect(f.port, &guest()).unwrap();
    let o = c.open("dir", access::LIST, access::OPEN, access::OPT_DIRECTORY_FILE).unwrap();
    let r = c.s.fs_full_size_request(o.id);
    let fs = c.exchange(r, |s, b| s.on_fs_full_size(b)).unwrap();
    c.close(o.id);
    assert_eq!(fs.unit_bytes(), 4096);
    let (total, free) = disk_usage(&f.root);
    assert_eq!(fs.total_bytes(), total / 4096 * 4096);
    // Free space moves with whatever else writes to the disk: within 64 MiB.
    assert!(fs.available_bytes().abs_diff(free) < 64 << 20, "free {} vs {free}", fs.available_bytes());
    assert!(fs.free_bytes() >= fs.available_bytes() && fs.total_bytes() >= fs.free_bytes());
}

/// (total, free) bytes of the disk holding `path`, as Python's shutil.disk_usage says.
fn disk_usage(path: &Path) -> (u64, u64) {
    let out = Command::new(python()).args(["-c", "import shutil,sys; u=shutil.disk_usage(sys.argv[1]); print(u.total, u.free)"]).arg(path).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut it = text.split_whitespace().map(|v| v.parse::<u64>().unwrap());
    (it.next().unwrap(), it.next().unwrap())
}

#[test]
fn list_read_write_rename_delete() {
    let f = fixture("ops", &[]);
    let mut c = Client::connect(f.port, &guest()).unwrap();
    assert_eq!(c.s.session_flags & 1, 1, "guest session");
    assert_eq!(c.list(""), ["dir"]);
    assert_eq!(c.list("dir"), ["hello.txt", "sub"]);
    let o = c.open("dir/hello.txt", access::READ, access::OPEN, 0).unwrap();
    assert_eq!(o.end_of_file, 15);
    assert_eq!(c.read(o.id, 0, 4096), b"hello over smb\n");
    assert_eq!(c.read(o.id, 15, 4096), b"", "end of file");
    c.close(o.id);
    assert_eq!(c.open("dir/missing", access::READ, access::OPEN, 0).unwrap_err(), Error::Status(status::OBJECT_NAME_NOT_FOUND));
    assert_eq!(c.open("nodir/x", access::READ, access::OPEN, 0).unwrap_err(), Error::Status(status::OBJECT_PATH_NOT_FOUND));
    // CREATE and CLOSE compounded: attributes in one round trip, and a failed CREATE.
    let r = c.s.create_close_request("dir/hello.txt", access::FILE_READ_ATTRIBUTES, 0, access::SHARE_ALL, access::OPEN, 0);
    assert_eq!(c.exchange(r, |s, b| s.on_create_close(b)).unwrap().end_of_file, 15);
    let r = c.s.create_close_request("dir/missing", access::FILE_READ_ATTRIBUTES, 0, access::SHARE_ALL, access::OPEN, 0);
    assert_eq!(c.exchange(r, |s, b| s.on_create_close(b)).unwrap_err(), Error::Status(status::OBJECT_NAME_NOT_FOUND));
    let r = c.s.create_close_request("dir/made", access::LIST, access::ATTR_DIRECTORY, access::SHARE_ALL, access::CREATE, access::OPT_DIRECTORY_FILE);
    assert!(c.exchange(r, |s, b| s.on_create_close(b)).unwrap().is_directory());
    let r = c.s.create_close_request("dir/made", access::DELETE, 0, access::SHARE_ALL, access::OPEN, access::OPT_DIRECTORY_FILE | access::OPT_DELETE_ON_CLOSE);
    c.exchange(r, |s, b| s.on_create_close(b)).unwrap();
    assert!(!f.root.join("dir/made").exists());

    // A 3 MiB file in 1 MiB writes (multi-credit), read back in one pass.
    let data: Vec<u8> = (0..3u32 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let o = c.open("dir/big.bin", access::READ | access::WRITE, access::OVERWRITE_IF, 0).unwrap();
    for (i, chunk) in data.chunks(1 << 20).enumerate() {
        assert_eq!(c.write(o.id, (i << 20) as u64, chunk), 1 << 20);
    }
    let r = c.s.flush_request(o.id);
    c.exchange(r, |s, b| s.on_flush(b)).unwrap();
    let mut back = Vec::new();
    while back.len() < data.len() {
        back.extend(c.read(o.id, back.len() as u64, 1 << 20));
    }
    assert!(back == data);
    let r = c.s.truncate_request(o.id, 10);
    c.exchange(r, |s, b| s.on_set_info(b)).unwrap();
    c.close(o.id);
    assert_eq!(std::fs::metadata(f.root.join("dir/big.bin")).unwrap().len(), 10);

    let o = c.open("dir/big.bin", access::DELETE | access::FILE_READ_ATTRIBUTES, access::OPEN, 0).unwrap();
    let r = c.s.rename_request(o.id, "dir/sub/moved.bin", true);
    c.exchange(r, |s, b| s.on_set_info(b)).unwrap();
    c.close(o.id);
    assert_eq!(c.list("dir/sub"), ["moved.bin"]);
    let o = c.open("dir/sub", access::DELETE | access::FILE_READ_ATTRIBUTES, access::OPEN, access::OPT_DIRECTORY_FILE | access::OPT_DELETE_ON_CLOSE);
    assert_eq!(o.unwrap_err(), Error::Status(status::DIRECTORY_NOT_EMPTY));
    let o = c.open("dir/sub/moved.bin", access::DELETE | access::FILE_READ_ATTRIBUTES, access::OPEN, access::OPT_NON_DIRECTORY_FILE | access::OPT_DELETE_ON_CLOSE).unwrap();
    c.close(o.id);
    assert!(c.list("dir/sub").is_empty());
}

#[test]
fn named_user_ntlmv2() {
    let f = fixture("user", &["--user", "prismos", "--password", "fixture-only-secret"]);
    let good = Credentials { user: "prismos".into(), password: "fixture-only-secret".into(), workstation: "prismos".into(), ..Default::default() };
    let c = Client::connect(f.port, &good).unwrap();
    assert_eq!(c.s.session_flags, 0, "a user session, not guest");
    let bad = Credentials { password: "wrong".into(), ..good.clone() };
    assert_eq!(Client::connect(f.port, &bad).err(), Some(Error::Status(status::LOGON_FAILURE)));
    // Anonymous: the session is a guest's, and the share (as `valid users`) refuses it.
    assert_eq!(Client::connect(f.port, &guest()).err(), Some(Error::Status(status::ACCESS_DENIED)));
}

#[test]
#[ignore = "benchmark: prints host-side rates"]
fn host_throughput() {
    let f = fixture("bench", &[]);
    let mut c = Client::connect(f.port, &guest()).unwrap();
    let total = 256usize << 20;
    for &block in &[64usize << 10, 1 << 20] {
        let data = vec![0x5au8; block];
        let o = c.open("w.bin", access::READ | access::WRITE, access::OVERWRITE_IF, 0).unwrap();
        let t = Instant::now();
        for i in 0..total / block {
            c.write(o.id, (i * block) as u64, &data);
        }
        let w = t.elapsed();
        let t = Instant::now();
        for i in 0..total / block {
            assert_eq!(c.read(o.id, (i * block) as u64, block as u32).len(), block);
        }
        let r = t.elapsed();
        c.close(o.id);
        println!("host codec, {} KiB requests: write {:.0} MiB/s, read {:.0} MiB/s", block >> 10,
            (total >> 20) as f64 / w.as_secs_f64(), (total >> 20) as f64 / r.as_secs_f64());
    }
    let t = Instant::now();
    let n = 2000;
    for _ in 0..n {
        let r = c.s.echo_request();
        c.exchange(r, |s, b| s.on_echo(b)).unwrap();
    }
    println!("host codec: ECHO round trip {:.0} us", t.elapsed().as_secs_f64() * 1e6 / n as f64);
}

/// Against a real server: `PRISM_SMB_LIVE="host share user password"` (diagnostics).
#[test]
#[ignore = "needs a real SMB server"]
fn live_server() {
    let spec = std::env::var("PRISM_SMB_LIVE").expect("PRISM_SMB_LIVE");
    let f: Vec<&str> = spec.splitn(4, ' ').collect();
    let creds = Credentials { user: f[2].into(), password: f[3].into(), workstation: "prismos".into(), ..Default::default() };
    let tcp = TcpStream::connect((f[0], 445)).unwrap();
    let mut c = Client { tcp, s: Session::new([7; 16]) };
    let r = c.s.negotiate_request();
    c.exchange(r, |s, b| s.on_negotiate(b).map(|_| ())).unwrap();
    println!("negotiated {:?}", c.s.negotiated);
    let r = c.s.session_setup_request();
    let auth = c.exchange(r, |s, b| s.session_setup_finish(b, &creds, [3; 8], prism_smb::unix_to_filetime(1_763_000_000, 0))).unwrap();
    c.exchange(Ok(auth), |s, b| s.on_session_setup(b)).unwrap();
    let r = c.s.tree_connect_request(f[0], f[1]);
    println!("tree {:?}", c.exchange(r, |s, b| s.on_tree_connect(b)));
    println!("credits {}", c.s.credits());
    let o = c.open("", access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, access::OPEN, 0);
    println!("open root: {:?}", o.as_ref().map(|o| o.attributes));
    if let Ok(o) = o { c.close(o.id); }
    let r = c.s.create_close_request("", access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::SHARE_ALL, access::OPEN, 0);
    println!("create_close root: {:?}", c.exchange(r, |s, b| s.on_create_close(b)).map(|o| o.attributes));
    let r = c.s.create_close_request("config", access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::SHARE_ALL, access::OPEN, 0);
    println!("create_close config: {:?}", c.exchange(r, |s, b| s.on_create_close(b)).map(|o| o.attributes));
    let o = c.open("", access::LIST, access::OPEN, access::OPT_DIRECTORY_FILE);
    println!("open root dir: {:?}", o.as_ref().map(|o| o.attributes));
    if let Ok(o) = o {
        let r = c.s.query_directory_request(o.id, true);
        println!("list: {:?}", c.exchange(r, |s, b| s.on_query_directory(b)).map(|v| v.map(|v| v.len())));
    }
}
