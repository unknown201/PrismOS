//! Write to a test pool's image files (never a real disk: this opens regular files only),
//! so that real OpenZFS can then judge the result (tools/zfs_vm.py).
//!
//!   cargo run -p prism-zfs --example rw -- <vdev 0 image>,<vdev 1 image> <command>
//!
//! Commands, any number of them separated by the word `then`, with a commit at the end:
//!   replay                                  (first) open a pool that was not exported and replay its intent logs
//!   touch                                   rewrite the meta object set and nothing else
//!   put <dataset> <folder> <name> <local>   a new file with a local file's contents
//!   write <dataset> <path> <offset> <local> a local file's bytes into an existing file
//!   truncate <dataset> <path> <size>
//!   mkdir <dataset> <folder> <name>
//!   rm <dataset> <folder> <name>            remove a file
//!   rmdir <dataset> <folder> <name>         remove an empty folder
//!   mv <dataset> <folder> <name> <folder> <name>   rename or move
//!   ln <dataset> <file path> <folder> <name>       a hard link
//!   symlink <dataset> <folder> <name> <target>
//!   chmod <dataset> <path> <octal mode>
//!   chown <dataset> <path> <uid> <gid>
//!   setxattr <dataset> <path> <name> <local file with the value>
//!   rmxattr <dataset> <path> <name>
//!   many <dataset> <folder> <prefix> <n>    n small files named <prefix>0, <prefix>1, ...
//!   commit                                  end the transaction group here
//!   leave-open                              (last) do not export the pool at the end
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
    // `replay` as the first command: the pool was not exported (its machine stopped);
    // open it all the same and replay its intent logs.
    let crashed = args.get(1).map(String::as_str) == Some("replay");
    let mut writer = if crashed { Writer::open_crashed(&mut disks) } else { Writer::open(&mut disks) }.expect("open for writing");
    println!("pool {:?} open for writing at txg {}", writer.pool.name, writer.txg);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let when = (now, 0);
    for op in args[1..].split(|a| a == "then") {
        let arg = |i: usize| op.get(i).map(String::as_str).unwrap_or("");
        match arg(0) {
            "touch" => writer.touch(),
            "leave-open" => {}
            "replay" => println!("{} intent log records replayed", writer.replay_logs(&mut disks, when).expect("replay")),
            "commit" => {
                writer.commit(&mut disks, now).expect("commit");
                println!("committed; the pool is at txg {}", writer.pool.txg);
            }
            "put" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let folder = writer.lookup(&mut disks, fs, arg(2)).expect("the folder");
                let data = std::fs::read(arg(4)).expect("the local file");
                let file = writer.create_file(&mut disks, fs, folder, arg(3), 0o644, 0, 0, when).expect("create");
                // A megabyte at a time, as a copy would arrive.
                for (i, piece) in data.chunks(1 << 20).enumerate() {
                    writer.write_file(&mut disks, fs, file, (i as u64) << 20, piece, when).expect("write");
                }
                println!("{} bytes in new object {file}", data.len());
            }
            "write" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let file = writer.lookup(&mut disks, fs, arg(2)).expect("the file");
                let data = std::fs::read(arg(4)).expect("the local file");
                writer.write_file(&mut disks, fs, file, arg(3).parse().expect("an offset"), &data, when).expect("write");
            }
            "truncate" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let file = writer.lookup(&mut disks, fs, arg(2)).expect("the file");
                writer.truncate(&mut disks, fs, file, arg(3).parse().expect("a size"), when).expect("truncate");
            }
            "mkdir" | "rm" | "rmdir" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let folder = writer.lookup(&mut disks, fs, arg(2)).expect("the folder");
                match arg(0) {
                    "mkdir" => drop(writer.mkdir(&mut disks, fs, folder, arg(3), 0o755, 0, 0, when).expect("mkdir")),
                    "rm" => writer.remove_file(&mut disks, fs, folder, arg(3), when).expect("rm"),
                    _ => writer.rmdir(&mut disks, fs, folder, arg(3), when).expect("rmdir"),
                }
            }
            // `ln <dataset> <file path> <folder> <name>`, `symlink <dataset> <folder> <name> <target>`,
            // `chmod <dataset> <path> <octal mode>`, `chown <dataset> <path> <uid> <gid>`.
            "ln" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let file = writer.lookup(&mut disks, fs, arg(2)).expect("the file");
                let folder = writer.lookup(&mut disks, fs, arg(3)).expect("the folder");
                writer.hard_link(&mut disks, fs, file, folder, arg(4), when).expect("ln");
            }
            "symlink" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let folder = writer.lookup(&mut disks, fs, arg(2)).expect("the folder");
                writer.symlink(&mut disks, fs, folder, arg(3), arg(4), 0, 0, when).expect("symlink");
            }
            "chmod" | "chown" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let object = writer.lookup(&mut disks, fs, arg(2)).expect("the path");
                let change = match arg(0) {
                    "chmod" => prism_zfs::zpl::Change { mode: Some(u32::from_str_radix(arg(3), 8).expect("an octal mode")), ..Default::default() },
                    _ => prism_zfs::zpl::Change { uid: Some(arg(3).parse().expect("a uid")), gid: Some(arg(4).parse().expect("a gid")), ..Default::default() },
                };
                writer.set_attributes(&mut disks, fs, object, change, when).expect("change");
            }
            // `setxattr <dataset> <path> <name> <local file with the value>`, `rmxattr <dataset> <path> <name>`.
            "setxattr" | "rmxattr" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let object = writer.lookup(&mut disks, fs, arg(2)).expect("the path");
                match arg(0) {
                    "setxattr" => writer.set_xattr(&mut disks, fs, object, arg(3), &std::fs::read(arg(4)).expect("the value's file"), when).expect("setxattr"),
                    _ => writer.remove_xattr(&mut disks, fs, object, arg(3), when).expect("rmxattr"),
                }
            }
            "mv" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let from = writer.lookup(&mut disks, fs, arg(2)).expect("the folder");
                let to = writer.lookup(&mut disks, fs, arg(4)).expect("the target folder");
                writer.rename(&mut disks, fs, from, arg(3), to, arg(5), when).expect("mv");
            }
            // `many <dataset> <folder> <prefix> <count>`: that many small files.
            "many" => {
                let fs = writer.open_fs(&mut disks, arg(1)).expect("the dataset");
                let folder = writer.lookup(&mut disks, fs, arg(2)).expect("the folder");
                for i in 0..arg(4).parse::<u64>().expect("a count") {
                    let file = writer.create_file(&mut disks, fs, folder, &format!("{}{i}", arg(3)), 0o644, 0, 0, when).expect("create");
                    writer.write_file(&mut disks, fs, file, 0, format!("file {i}
").as_bytes(), when).expect("write");
                }
            }
            other => panic!("unknown command {other:?}"),
        }
    }
    // The pool is handed back exported, unless the last command was `leave-open` (then
    // it stays marked as in use by us, as after a stop without warning).
    if args.last().map(String::as_str) == Some("leave-open") {
        writer.commit(&mut disks, now).expect("commit");
        println!("done; the pool is at txg {} and still marked as ours", writer.pool.txg);
    } else {
        let txg = writer.txg;
        writer.export(&mut disks, now).expect("commit and export");
        println!("done; the pool is exported (last transaction group at most {txg})");
    }
}
