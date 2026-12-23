//! UEFI disk image assembly (ADR-002).
//!
//! GPT disk with one EFI System Partition holding:
//!   efi/boot/bootx64.efi   the rust-osdev `bootloader` UEFI stage
//!   kernel-x86_64          PrismCore ELF
//!   ramdisk                ustar archive of user programs
//!   unlock                 64 KiB of zeros: the unlock record authd keeps (setup proposal S4)
//!   host                   16 KiB of zeros: the machine's own settings (roadmap Section 6.2)
//! then `prism-meta` (META_MIB) and `prism-data` (the rest of a DISK_GIB disk): the CasFS
//! pool's metadata and chunk partitions, which `casd` formats on first use. The ESP has a fixed size, so the
//! two later partitions start at fixed sectors: the image file is DISK_GIB (sparse), and a
//! deploy flashes only its head (`prismos-head.img`: protective MBR, GPT, ESP), leaving the
//! store and the data partition on the VM's disk as they were. A fresh flash therefore keeps
//! installed packages and files; only a disk made before this layout starts empty.
//!
//! The bootloader binary is built once with `cargo install bootloader-x86_64-uefi`. Its
//! dependencies use nightly features, so only that child process runs with
//! `RUSTC_BOOTSTRAP=1`; PrismOS itself stays on the stable toolchain (ADR-003).

use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const BOOTLOADER_VERSION: &str = "0.11.17";
/// The whole disk (sparse locally; the VM disk is resized to it once).
pub const DISK_GIB: u64 = 8;
/// The ESP's fixed size (kernel slot, bootloader, ramdisk with firmware and cubins).
pub const ESP_MIB: u64 = 128;
/// Size of the CasFS metadata partition.
pub const META_MIB: u64 = 256;
/// The kernel file on the ESP is padded to this size so a kernel package can be written
/// into its clusters in place (stage 3c, single boot slot).
pub const KERNEL_SLOT: u64 = 4 * 1024 * 1024;
/// The unlock record's file on the ESP (`unlock`): what a locked node reads before it has
/// its secret (the cluster's name, key slots, the interface's certificate), rewritten in
/// place by authd.
pub const UNLOCK_BYTES: u64 = 64 * 1024;

/// A zero file of the unlock record's size, next to `near`.
pub fn unlock_file(near: &Path) -> PathBuf {
    let p = near.with_file_name("unlock.bin");
    fs::write(&p, vec![0u8; UNLOCK_BYTES as usize]).expect("write unlock.bin");
    p
}

/// The host record's file on the ESP (`host`, prism_abi::host): a machine's own settings,
/// empty in every image and written in place by init for the console.
pub const HOST_BYTES: u64 = 16 * 1024;

/// A zero file of the host record's size, next to `near`.
pub fn host_file(near: &Path) -> PathBuf {
    let p = near.with_file_name("host.bin");
    fs::write(&p, vec![0u8; HOST_BYTES as usize]).expect("write host.bin");
    p
}

pub fn ensure_uefi_bootloader(out: &Path) -> PathBuf {
    let root = out.join("bootloader");
    let efi = root.join("bin").join("bootloader-x86_64-uefi.efi");
    let stamp = root.join("version.txt");
    if efi.exists() && fs::read_to_string(&stamp).ok().as_deref() == Some(BOOTLOADER_VERSION) {
        return efi;
    }
    fs::create_dir_all(&root).unwrap();
    println!("xtask: building bootloader-x86_64-uefi {BOOTLOADER_VERSION} (one-time)");

    // Current LLVM turns the uefi crate's UCS-2 strlen loop into a call to `wcslen`, which
    // no libc provides on this target. Link a hand-written one.
    let wcslen_rs = root.join("wcslen.rs");
    let wcslen_obj = root.join("wcslen.o");
    fs::write(&wcslen_rs, WCSLEN_SRC).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let status = Command::new(rustc)
        .args(["--target", "x86_64-unknown-uefi", "--crate-type", "lib", "--emit", "obj", "-O"])
        .arg("-o")
        .arg(&wcslen_obj)
        .arg(&wcslen_rs)
        .status()
        .expect("run rustc for wcslen.o");
    assert!(status.success(), "failed to compile wcslen.o");

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(cargo)
        .args(["install", "bootloader-x86_64-uefi", "--version", BOOTLOADER_VERSION, "--locked"])
        .args(["--target", "x86_64-unknown-uefi"])
        .arg("--root")
        .arg(&root)
        // The loader's dependencies use `#![feature]`; this flag lets the stable compiler
        // accept them for this child process only. PrismOS itself never needs it.
        .env("RUSTC_BOOTSTRAP", "1")
        .env("RUSTFLAGS", format!("-C link-arg={}", wcslen_obj.display()))
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .stdin(Stdio::null())
        .status()
        .expect("run cargo install");
    assert!(status.success() && efi.exists(), "failed to build the UEFI bootloader");
    fs::write(&stamp, BOOTLOADER_VERSION).unwrap();
    efi
}

/// `PRISM_BOOT_STUB=1`: the disk image starts through `boot/prism-boot`.
pub fn boot_stub_wanted() -> bool {
    std::env::var("PRISM_BOOT_STUB").is_ok_and(|v| v.trim() == "1")
}

/// `boot/prism-boot` built for UEFI (a workspace of its own, no dependency).
pub fn ensure_boot_stub(out: &Path) -> PathBuf {
    let root = out.parent().expect("the repository").join("boot").join("prism-boot");
    let target = out.join("boot-stub");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "--release", "--target", "x86_64-unknown-uefi", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .stdin(Stdio::null())
        .status()
        .expect("run cargo for prism-boot");
    let efi = target.join("x86_64-unknown-uefi").join("release").join("prism-boot.efi");
    assert!(status.success() && efi.exists(), "failed to build boot/prism-boot");
    efi
}

const WCSLEN_SRC: &str = r#"#![no_std]
core::arch::global_asm!(
    ".globl wcslen",
    "wcslen:",
    "xor eax, eax",
    "2:",
    "cmp word ptr [rcx + rax*2], 0",
    "je 3f",
    "inc rax",
    "jmp 2b",
    "3:",
    "ret",
);
"#;

pub fn create_uefi_image(kernel: &Path, ramdisk: &Path, efi_loader: &Path, out_img: &Path) {
    let fat_path = out_img.with_extension("fat");
    // Kernel slot: stripped and zero padded to KERNEL_SLOT.
    let padded = out_img.with_file_name("kernel-slot.bin");
    let mut k = crate::publish::stripped(kernel).unwrap_or_else(|| fs::read(kernel).expect("read kernel"));
    assert!(k.len() as u64 <= KERNEL_SLOT, "kernel ({} bytes) exceeds the {KERNEL_SLOT}-byte slot", k.len());
    k.resize(KERNEL_SLOT as usize, 0);
    fs::write(&padded, &k).expect("write padded kernel");
    let unlock = unlock_file(out_img);
    let host = host_file(out_img);
    let mut files: Vec<(&str, &Path)> = vec![("efi/boot/bootx64.efi", efi_loader), ("kernel-x86_64", &padded), ("unlock", &unlock), ("host", &host), ("ramdisk", ramdisk)];
    // A measured start (docs/proposals/2026-12-23-tpm-measured-unlock.md), only when asked
    // for: the stub is what the firmware starts, and the loader stands beside it. Without
    // PRISM_BOOT_STUB=1 the boot partition is laid out as it always was.
    let stub = boot_stub_wanted().then(|| ensure_boot_stub(out_img.parent().expect("the image's folder")));
    if let Some(stub) = &stub {
        files[0] = ("efi/boot/bootx64.efi", stub);
        files.push(("efi/boot/loader.efi", efi_loader));
        println!("xtask: PRISM_BOOT_STUB=1: efi/boot/bootx64.efi is prism-boot (it measures, then starts efi/boot/loader.efi)");
    }
    create_fat(&files, &fat_path, ESP_MIB * 1024 * 1024);
    let meta_start = create_gpt(&fat_path, out_img);
    let _ = fs::remove_file(&fat_path);
    // The head a deploy flashes: everything before prism-meta (MBR, GPT, ESP). Not one byte
    // more: the store's superblocks are the first blocks of prism-meta.
    let head = out_img.with_file_name("prismos-head.img");
    let head_len = meta_start;
    let mut src = File::open(out_img).expect("open image");
    let mut dst = File::create(&head).expect("create head image");
    io::copy(&mut io::Read::take(&mut src, head_len), &mut dst).expect("copy head");
    // And its tail: the backup GPT (entries and header, the last 33 sectors), written at the
    // end of the disk by a deploy so both headers always come from the same build. Without
    // it the disk kept the backup header of its first format (another disk GUID).
    let tail = out_img.with_file_name("prismos-tail.img");
    let len = fs::metadata(out_img).expect("image size").len();
    let mut src = File::open(out_img).expect("open image");
    io::Seek::seek(&mut src, io::SeekFrom::Start(len - TAIL_SECTORS * 512)).expect("seek tail");
    let mut dst = File::create(&tail).expect("create tail image");
    io::copy(&mut io::Read::take(&mut src, TAIL_SECTORS * 512), &mut dst).expect("copy tail");
}

/// The backup GPT: 32 sectors of partition entries and the header in the last sector.
pub const TAIL_SECTORS: u64 = 33;

/// A FAT16 volume of `size` bytes holding `files`, written in order (so each is one run of
/// clusters on a fresh volume).
pub fn create_fat(files: &[(&str, &Path)], fat_path: &Path, size: u64) {
    const MB: u64 = 1024 * 1024;
    let needed: u64 = files.iter().map(|(_, p)| fs::metadata(p).unwrap().len()).sum();
    assert!(needed + 2 * MB <= size, "ESP contents ({needed} bytes) exceed the {} MiB partition", size / MB);

    let fat_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(fat_path)
        .unwrap();
    fat_file.set_len(size).unwrap();
    fatfs::format_volume(
        &fat_file,
        fatfs::FormatVolumeOptions::new()
            .volume_label(*b"PRISMOS    ")
            .fat_type(fatfs::FatType::Fat16),
    )
    .expect("format FAT");
    let fs = fatfs::FileSystem::new(&fat_file, fatfs::FsOptions::new()).expect("open FAT");
    let root = fs.root_dir();
    for (dest, src) in files {
        let parts: Vec<&str> = dest.split('/').collect();
        let mut dir = root.clone();
        for d in &parts[..parts.len() - 1] {
            dir = dir.create_dir(d).expect("create dir");
        }
        let mut f = dir.create_file(parts[parts.len() - 1]).expect("create file");
        f.truncate().unwrap();
        io::copy(&mut File::open(src).unwrap(), &mut f).expect("copy into FAT");
        f.flush().unwrap();
    }
}

/// A disk image with a GPT and one partition, the ESP `fat_image` (a live USB stick).
pub fn create_esp_disk(fat_image: &Path, out: &Path) {
    let esp_len = fs::metadata(fat_image).unwrap().len();
    // 1 MiB before the ESP, 1 MiB after it for the backup table.
    let disk_size = esp_len + 2 * 1024 * 1024;
    let mut disk = fs::OpenOptions::new().create(true).truncate(true).read(true).write(true).open(out).unwrap();
    disk.set_len(disk_size).unwrap();
    let mbr = gpt::mbr::ProtectiveMBR::with_lb_size(u32::try_from((disk_size / 512) - 1).unwrap_or(0xFFFF_FFFF));
    mbr.overwrite_lba0(&mut disk).expect("protective MBR");
    let block = gpt::disk::LogicalBlockSize::Lb512;
    let mut g = gpt::GptConfig::new()
        .writable(true)
        .initialized(false)
        .logical_block_size(block)
        .create_from_device(Box::new(&mut disk), None)
        .expect("create GPT");
    g.update_partitions(Default::default()).unwrap();
    let id = g.add_partition("boot", esp_len, gpt::partition_types::EFI, 0, None).expect("add ESP");
    let start = g.partitions().get(&id).unwrap().bytes_start(block).unwrap();
    g.write().expect("write GPT");
    disk.seek(io::SeekFrom::Start(start)).unwrap();
    io::copy(&mut File::open(fat_image).unwrap(), &mut disk).expect("copy ESP");
}

/// Writes the partition table and the ESP; returns the byte offset of prism-meta.
fn create_gpt(fat_image: &Path, out: &Path) -> u64 {
    let mut disk = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(out)
        .unwrap();
    let partition_size = fs::metadata(fat_image).unwrap().len();
    let store_size = META_MIB * 1024 * 1024;
    let disk_size = DISK_GIB * 1024 * 1024 * 1024;
    // Sparse: only the head and the GPT backup take space on the build machine.
    #[cfg(windows)]
    {
        let _ = Command::new("fsutil").args(["sparse", "setflag"]).arg(out).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    disk.set_len(disk_size).unwrap();
    // Everything after the ESP and the store, minus room for the backup GPT.
    let data_size = disk_size - 2 * 1024 * 1024 - partition_size - store_size - 4 * 1024 * 1024;

    let mbr = gpt::mbr::ProtectiveMBR::with_lb_size(
        u32::try_from((disk_size / 512) - 1).unwrap_or(0xFFFF_FFFF),
    );
    mbr.overwrite_lba0(&mut disk).expect("protective MBR");

    let block = gpt::disk::LogicalBlockSize::Lb512;
    let mut g = gpt::GptConfig::new()
        .writable(true)
        .initialized(false)
        .logical_block_size(block)
        .create_from_device(Box::new(&mut disk), None)
        .expect("create GPT");
    g.update_partitions(Default::default()).unwrap();
    let id = g
        .add_partition("boot", partition_size, gpt::partition_types::EFI, 0, None)
        .expect("add ESP");
    let start = g.partitions().get(&id).unwrap().bytes_start(block).unwrap();
    let meta = g
        .add_partition("prism-meta", store_size, gpt::partition_types::LINUX_FS, 0, None)
        .expect("add metadata partition");
    let meta_start = g.partitions().get(&meta).unwrap().bytes_start(block).unwrap();
    g.add_partition("prism-data", data_size, gpt::partition_types::LINUX_FS, 0, None)
        .expect("add data partition");
    g.write().expect("write GPT");

    disk.seek(io::SeekFrom::Start(start)).unwrap();
    io::copy(&mut File::open(fat_image).unwrap(), &mut disk).expect("copy ESP");
    assert!(start + partition_size <= meta_start, "the ESP overlaps prism-meta");
    meta_start
}
