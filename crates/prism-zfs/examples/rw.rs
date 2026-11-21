//! Write to a test pool's image files (never a real disk: this opens regular files only),
//! so that real OpenZFS can then judge the result (tools/zfs_vm.py).
//!
//!   cargo run -p prism-zfs --example rw -- <vdev 0 image>,<vdev 1 image> <command>
//!
//! Commands: `touch [n]` commits n transaction groups that each rewrite the meta object
//! set and nothing else (the smallest real commit); `put <dataset> <folder> <name>
//! <local file>` creates a file.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use prism_zfs::txg::Writer;
use prism_zfs::{Disks, DisksMut, Error, Result};

struct Images(Vec<File>);

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

impl Images {
    fn file(&mut self, vdev: u64) -> Result<&mut File> {
        self.0.get_mut(vdev as usize).ok_or(Error::Io(format!("no image for vdev {vdev}")))
    }
}

impl Disks for Images {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
        let file = self.file(vdev)?;
        file.seek(SeekFrom::Start(offset)).and_then(|_| file.read_exact(buf)).map_err(io)
    }
}

impl DisksMut for Images {
    fn write(&mut self, vdev: u64, offset: u64, data: &[u8]) -> Result<()> {
        let file = self.file(vdev)?;
        file.seek(SeekFrom::Start(offset)).and_then(|_| file.write_all(data)).map_err(io)
    }
    fn size(&mut self, vdev: u64) -> Result<u64> {
        Ok(self.file(vdev)?.metadata().map_err(io)?.len())
    }
    fn flush(&mut self) -> Result<()> {
        self.0.iter_mut().try_for_each(|f| f.sync_data()).map_err(io)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut disks = Images(args[0].split(',').map(|p| {
        let meta = std::fs::metadata(p).expect("the image");
        assert!(meta.is_file(), "{p} is not a regular file: this tool writes test images only");
        OpenOptions::new().read(true).write(true).open(p).expect("open the image")
    }).collect());
    let mut writer = Writer::open(&mut disks).expect("open for writing");
    println!("pool {:?} open for writing at txg {}", writer.pool.name, writer.txg);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match arg(1) {
        "touch" => {
            for _ in 0..arg(2).parse().unwrap_or(1) {
                writer.touch();
                writer.commit(&mut disks, now).expect("commit");
                println!("committed; the pool is at txg {}", writer.pool.txg);
            }
        }
        // `put <dataset> <folder> <name> <local file>`: a new file with the local file's
        // contents, written a megabyte at a time, in one transaction group.
        "put" => {
            let fs = writer.open_fs(&mut disks, arg(2)).expect("the dataset");
            let folder = writer.lookup(&mut disks, fs, arg(3)).expect("the folder");
            let data = std::fs::read(arg(5)).expect("the local file");
            let file = writer.create_file(&mut disks, fs, folder, arg(4), 0o644, 0, 0, (now, 0)).expect("create");
            for (i, piece) in data.chunks(1 << 20).enumerate() {
                writer.write_file(&mut disks, fs, file, (i as u64) << 20, piece, (now, 0)).expect("write");
            }
            writer.commit(&mut disks, now).expect("commit");
            println!("{} bytes in object {file}; the pool is at txg {}", data.len(), writer.pool.txg);
        }
        other => panic!("unknown command {other:?}"),
    }
}
