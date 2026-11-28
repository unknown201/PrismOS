//! Compare what the reader sees with what the pool's own host sees: print `sha256sum`
//! lines for every file under a folder of a dataset (and `link -> target` lines), read
//! through prism-zfs from the pool's disks.
//!
//!   cargo run --release -p prism-zfs --example verify -- "<ssh command>" <vdev 0 device>,<vdev 1 device> <dataset> <folder>
//!   cargo run --release -p prism-zfs --example verify -- file <image>,<image> <dataset> <folder>
//!
//! Over ssh the devices are read by one small Python program started on the far side once
//! (requests on its input, bytes on its output), read-only; `diff` the output with
//! `cd <mountpoint>/<folder> && find . -type f | sort | xargs -d '\n' sha256sum` there. The
//! pool may be in use: files that change meanwhile differ, files at rest must not.
use std::collections::HashMap;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::process::{Child, Command, Stdio};

use prism_zfs::pool::{Fs, Kind, Pool};
use prism_zfs::{Disks, Error, Result};
use sha2::{Digest, Sha256};

const SERVER: &str = "import sys,os\nfds=[os.open(p,os.O_RDONLY) for p in sys.argv[1:]]\ni=sys.stdin.buffer; o=sys.stdout.buffer\nwhile True:\n l=i.readline()\n if not l: break\n v,off,n=map(int,l.split())\n d=os.pread(fds[v],n,off)\n o.write(len(d).to_bytes(4,'little')+d); o.flush()\n";

enum Source {
    Files(Vec<std::fs::File>),
    Remote(Child),
}

struct Cached {
    source: Source,
    /// Metadata blocks are read again and again; file data goes by once.
    cache: HashMap<(u64, u64, usize), Vec<u8>>,
    cached: usize,
    reads: u64,
    bytes: u64,
}

impl Disks for Cached {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
        if let Some(hit) = self.cache.get(&(vdev, offset, buf.len())) {
            buf.copy_from_slice(hit);
            return Ok(());
        }
        match &mut self.source {
            Source::Files(files) => {
                let f = files.get_mut(vdev as usize).ok_or(Error::Io(format!("no image for vdev {vdev}")))?;
                f.seek(SeekFrom::Start(offset)).and_then(|_| f.read_exact(buf)).map_err(|e| Error::Io(e.to_string()))?;
            }
            Source::Remote(child) => {
                let io = |e: std::io::Error| Error::Io(e.to_string());
                writeln!(child.stdin.as_mut().unwrap(), "{vdev} {offset} {}", buf.len()).map_err(io)?;
                child.stdin.as_mut().unwrap().flush().map_err(io)?;
                let out = child.stdout.as_mut().unwrap();
                let mut len = [0u8; 4];
                out.read_exact(&mut len).map_err(io)?;
                if u32::from_le_bytes(len) as usize != buf.len() {
                    return Err(Error::Io(format!("a short read at {offset} of vdev {vdev}")));
                }
                out.read_exact(buf).map_err(io)?;
            }
        }
        self.reads += 1;
        self.bytes += buf.len() as u64;
        if buf.len() <= 16384 {
            if self.cached > 256 << 20 {
                self.cache.clear();
                self.cached = 0;
            }
            self.cached += buf.len();
            self.cache.insert((vdev, offset, buf.len()), buf.to_vec());
        }
        Ok(())
    }
}

fn walk(fs: &Fs, disks: &mut Cached, object: u64, path: &str, out: &mut impl Write, counts: &mut (u64, u64, u64)) {
    let mut entries = fs.read_dir(disks, object).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for e in entries {
        let at = format!("{path}/{}", e.name);
        match e.kind {
            Kind::Dir => walk(fs, disks, e.object, &at, out, counts),
            Kind::File => {
                let size = fs.stat(disks, e.object).unwrap_or_else(|e| panic!("{at}: {e:?}")).size;
                let (mut hash, mut done) = (Sha256::new(), 0u64);
                while done < size {
                    let piece = fs.read(disks, e.object, done, 1 << 20).unwrap_or_else(|e| panic!("{at} at {done}: {e:?}"));
                    assert!(!piece.is_empty(), "{at}: ends at {done} of {size}");
                    hash.update(&piece);
                    done += piece.len() as u64;
                }
                let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
                writeln!(out, "{hex}  .{at}").unwrap();
                counts.0 += 1;
                counts.1 += size;
            }
            Kind::Symlink => {
                let target = fs.readlink(disks, e.object).unwrap_or_else(|e| format!("?{e:?}"));
                writeln!(out, "link .{at} -> {target}").unwrap();
                counts.2 += 1;
            }
            Kind::Other => {}
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let devices: Vec<&str> = args[1].split(',').collect();
    let source = if args[0] == "file" {
        Source::Files(devices.iter().map(|d| std::fs::File::open(d).expect("open an image")).collect())
    } else {
        let mut ssh = args[0].split_whitespace();
        let remote = format!("python3 -c \"$(printf '%b' '{}')\" {}", SERVER.replace('\n', "\\n").replace('\'', "'\\''"), devices.join(" "));
        Source::Remote(Command::new(ssh.next().unwrap()).args(ssh).arg(remote).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("start ssh"))
    };
    let mut disks = Cached { source, cache: HashMap::new(), cached: 0, reads: 0, bytes: 0 };
    let pool = Pool::open(&mut disks).expect("open the pool");
    let fs = pool.filesystem(&mut disks, &args[2]).expect("the dataset");
    let folder = args.get(3).map(String::as_str).unwrap_or("").trim_matches('/');
    let start = fs.lookup(&mut disks, folder).expect("the folder");
    let mut counts = (0, 0, 0);
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    walk(&fs, &mut disks, start, "", &mut out, &mut counts);
    out.flush().unwrap();
    eprintln!("pool {:?} txg {}: {} files, {} MiB, {} links; {} block reads, {} MiB read", pool.name, pool.txg, counts.0, counts.1 >> 20, counts.2, disks.reads, disks.bytes >> 20);
}
