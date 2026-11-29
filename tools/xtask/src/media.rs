//! Live media and the installer's template (setup proposal Section 11).
//!
//! A live boot runs PrismOS from memory: the firmware loads the bootloader, the kernel and
//! the ramdisk from the medium, and PrismOS never reads the medium again (blkd drives only
//! virtio-blk). The node comes up in setup mode; *Install to this disk* writes PrismOS to
//! the virtio disk from the template carried in the ramdisk (`install/esp-head` and
//! `install/esp-layout`, made here).
//!
//!   out/media/prismos.iso       ISO 9660 with an El Torito UEFI boot image (a CD, Proxmox ide2)
//!   out/media/prismos-live.img  a GPT disk with only the ESP (a USB stick: dd, Rufus, Etcher)
//!   out/media/pxe/              bootx64.efi, kernel-x86_64, ramdisk for a TFTP server, and
//!                               boot.ipxe for iPXE (firmware without a PXE driver: OVMF)

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use crate::image::{self, ESP_MIB, KERNEL_SLOT};

/// The ramdisk's room in the template's ESP: what a live ramdisk may grow to.
pub const RAMDISK_SLOT: u64 = 112 * 1024 * 1024;

/// The installer's template: the ESP as xtask lays it out on a disk image (FAT16, ESP_MIB,
/// the bootloader and the kernel slot), with a ramdisk file of RAMDISK_SLOT bytes written
/// last, so its clusters are one run at the end. Returns the volume up to the ramdisk's
/// first byte and the numbers the installer needs to put a ramdisk there.
pub fn installer_template(kernel: &Path, efi: &Path, out: &Path) -> (Vec<u8>, String) {
    let dir = out.join("template");
    fs::create_dir_all(&dir).unwrap();
    let padded = dir.join("kernel-slot.bin");
    let mut k = crate::publish::stripped(kernel).unwrap_or_else(|| fs::read(kernel).expect("read kernel"));
    assert!(k.len() as u64 <= KERNEL_SLOT, "kernel exceeds its slot");
    k.resize(KERNEL_SLOT as usize, 0);
    fs::write(&padded, &k).unwrap();
    let slot = dir.join("ramdisk-slot.bin");
    let f = fs::File::create(&slot).unwrap();
    f.set_len(RAMDISK_SLOT).unwrap();
    drop(f);
    let fat = dir.join("esp.fat");
    let unlock = image::unlock_file(&padded);
    image::create_fat(&[("efi/boot/bootx64.efi", efi), ("kernel-x86_64", &padded), ("unlock", &unlock), ("host", &image::host_file(&padded)), ("ramdisk", &slot)], &fat, ESP_MIB * 1024 * 1024);
    let img = fs::read(&fat).unwrap();
    let _ = fs::remove_file(&slot);
    let _ = fs::remove_file(&fat);

    // The volume's geometry (FAT16, as pkgd and the installer expect).
    let le16 = |o: usize| u16::from_le_bytes([img[o], img[o + 1]]) as u64;
    assert_eq!(le16(11), 512, "template: sector size");
    let spc = img[13] as u64;
    let reserved = le16(14);
    let fats = img[16] as u64;
    let root_entries = le16(17);
    let fat_sectors = le16(22);
    assert!(fat_sectors > 0 && root_entries > 0, "template: not FAT16");
    let root = (reserved + fats * fat_sectors) * 512;
    let data = root + (root_entries * 32).div_ceil(512) * 512;
    let cluster_bytes = spc * 512;
    // The ramdisk's directory entry (its 8.3 name) in the root directory.
    let dirent = (0..root_entries)
        .map(|i| root + i * 32)
        .find(|&o| &img[o as usize..o as usize + 11] == b"RAMDISK    ")
        .expect("template: no RAMDISK entry");
    let first = le16(dirent as usize + 26);
    let size = u32::from_le_bytes(img[dirent as usize + 28..dirent as usize + 32].try_into().unwrap()) as u64;
    assert_eq!(size, RAMDISK_SLOT, "template: ramdisk size");
    // One run of clusters, ending the chain.
    let clusters = RAMDISK_SLOT / cluster_bytes;
    for k in 0..clusters {
        let next = le16((reserved * 512 + (first + k) * 2) as usize);
        let want = if k + 1 == clusters { None } else { Some(first + k + 1) };
        match want {
            Some(n) => assert_eq!(next, n, "template: the ramdisk's clusters are not one run"),
            None => assert!(next >= 0xFFF8, "template: the ramdisk's chain does not end"),
        }
    }
    let at = data + (first - 2) * cluster_bytes;
    let layout = format!(
        "esp_bytes {}\nramdisk_at {at}\nramdisk_slot {RAMDISK_SLOT}\ndirent_at {dirent}\nfirst_cluster {first}\ncluster_bytes {cluster_bytes}\nfat_at {}\nfat_bytes {}\nfats {fats}\n",
        img.len(),
        reserved * 512,
        fat_sectors * 512
    );
    (img[..at as usize].to_vec(), layout)
}

/// The three live media from a built kernel and ramdisk.
pub fn build(kernel: &Path, ramdisk: &Path, efi: &Path, out: &Path) {
    let dir = out.join("media");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("pxe")).unwrap();
    let k = crate::publish::stripped(kernel).unwrap_or_else(|| fs::read(kernel).expect("read kernel"));
    let kfile = dir.join("pxe").join("kernel-x86_64");
    fs::write(&kfile, &k).unwrap();
    fs::copy(ramdisk, dir.join("pxe").join("ramdisk")).unwrap();
    fs::copy(efi, dir.join("pxe").join("bootx64.efi")).unwrap();
    // Firmware with a PXE driver loads bootx64.efi, which fetches the other two by TFTP.
    // Current OVMF builds (QEMU's, Proxmox's, Debian's) have none: there iPXE is the network
    // boot program, and this script has it fetch the files and start the bootloader, which
    // reads them from iPXE's file system.
    fs::write(
        dir.join("pxe").join("boot.ipxe"),
        "#!ipxe\n# PrismOS over the network: fetch the kernel and the ramdisk, then start the bootloader,\n# which reads them from the files iPXE holds.\nimgfetch --name kernel-x86_64 kernel-x86_64\nimgfetch --name ramdisk ramdisk\nchain bootx64.efi\n",
    )
    .unwrap();

    // A small ESP: only what the firmware loads (no kernel slot: nothing updates a medium).
    let need = fs::metadata(&kfile).unwrap().len() + fs::metadata(ramdisk).unwrap().len() + fs::metadata(efi).unwrap().len();
    let size = (need + 8 * 1024 * 1024).div_ceil(1024 * 1024) * 1024 * 1024;
    let fat = dir.join("esp.fat");
    image::create_fat(&[("efi/boot/bootx64.efi", efi), ("kernel-x86_64", &kfile), ("ramdisk", ramdisk)], &fat, size);

    iso(&fat, &dir.join("prismos.iso"));
    image::create_esp_disk(&fat, &dir.join("prismos-live.img"));
    let _ = fs::remove_file(&fat);
    println!("xtask: live media in {}: prismos.iso, prismos-live.img, pxe/", dir.display());
}

/// ISO 9660 with one El Torito entry for UEFI (platform 0xEF, no emulation): the FAT image
/// itself, last on the disc. Its sector count is 0, which UEFI firmware reads as "to the
/// end of the volume" (the image is larger than a count of 512-byte sectors can say).
fn iso(esp: &Path, out: &Path) {
    const S: usize = 2048;
    let esp_len = fs::metadata(esp).unwrap().len() as usize;
    let (pvd, brvd, term, lpath, mpath, root, catalog, image) = (16u32, 17u32, 18u32, 19u32, 20u32, 21u32, 22u32, 23u32);
    let total = image as usize + esp_len.div_ceil(S);
    let both32 = |b: &mut [u8], v: u32| {
        b[..4].copy_from_slice(&v.to_le_bytes());
        b[4..8].copy_from_slice(&v.to_be_bytes());
    };
    let both16 = |b: &mut [u8], v: u16| {
        b[..2].copy_from_slice(&v.to_le_bytes());
        b[2..4].copy_from_slice(&v.to_be_bytes());
    };
    let record = |lba: u32, len: u32, dir: bool, name: &[u8]| -> Vec<u8> {
        let n = 33 + name.len();
        let mut r = vec![0u8; n + n % 2];
        r[0] = r.len() as u8;
        both32(&mut r[2..10], lba);
        both32(&mut r[10..18], len);
        r[18..25].copy_from_slice(&[126, 11, 3, 0, 0, 0, 0]);
        r[25] = if dir { 2 } else { 0 };
        both16(&mut r[28..32], 1);
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r
    };
    let mut disc = vec![0u8; image as usize * S];
    let text = |b: &mut [u8], s: &str| {
        b.fill(b' ');
        b[..s.len()].copy_from_slice(s.as_bytes());
    };
    // The primary volume descriptor.
    {
        let d = &mut disc[pvd as usize * S..(pvd as usize + 1) * S];
        d[0] = 1;
        d[1..6].copy_from_slice(b"CD001");
        d[6] = 1;
        text(&mut d[8..40], "");
        text(&mut d[40..72], "PRISMOS");
        both32(&mut d[80..88], total as u32);
        both16(&mut d[120..124], 1);
        both16(&mut d[124..128], 1);
        both16(&mut d[128..132], S as u16);
        both32(&mut d[132..140], 10);
        d[140..144].copy_from_slice(&lpath.to_le_bytes());
        d[148..152].copy_from_slice(&mpath.to_be_bytes());
        d[156..190].copy_from_slice(&record(root, S as u32, true, &[0]));
        for (a, b) in [(190, 318), (318, 446), (446, 574), (574, 702), (702, 739), (739, 776), (776, 813)] {
            text(&mut d[a..b], "");
        }
        text(&mut d[574..702], "PRISMOS LIVE");
        for at in [813, 830, 847, 864] {
            d[at..at + 16].copy_from_slice(if at == 847 { b"0000000000000000" } else { b"2026110300000000" });
        }
        d[881] = 1;
    }
    // The boot record: where the catalog is.
    {
        let d = &mut disc[brvd as usize * S..(brvd as usize + 1) * S];
        d[1..6].copy_from_slice(b"CD001");
        d[6] = 1;
        d[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
        d[71..75].copy_from_slice(&catalog.to_le_bytes());
    }
    {
        let d = &mut disc[term as usize * S..(term as usize + 1) * S];
        d[0] = 255;
        d[1..6].copy_from_slice(b"CD001");
        d[6] = 1;
    }
    // Path tables: the root only.
    for (lba, be) in [(lpath, false), (mpath, true)] {
        let d = &mut disc[lba as usize * S..lba as usize * S + 10];
        d[0] = 1;
        d[2..6].copy_from_slice(&if be { root.to_be_bytes() } else { root.to_le_bytes() });
        d[6..8].copy_from_slice(&if be { 1u16.to_be_bytes() } else { 1u16.to_le_bytes() });
    }
    // The root directory: ".", "..", and the boot image as a file.
    {
        let mut r = record(root, S as u32, true, &[0]);
        r.extend(record(root, S as u32, true, &[1]));
        r.extend(record(image, esp_len as u32, false, b"EFIBOOT.IMG;1"));
        disc[root as usize * S..root as usize * S + r.len()].copy_from_slice(&r);
    }
    // The catalog: a validation entry for EFI, the default entry (no emulation).
    {
        let d = &mut disc[catalog as usize * S..catalog as usize * S + 64];
        d[0] = 1;
        d[1] = 0xEF;
        d[30] = 0x55;
        d[31] = 0xAA;
        let sum = d[..32].chunks(2).fold(0u16, |a, w| a.wrapping_add(u16::from_le_bytes([w[0], w[1]])));
        d[28..30].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
        d[32] = 0x88;
        d[40..44].copy_from_slice(&image.to_le_bytes());
    }
    let mut f = fs::File::create(out).unwrap();
    f.write_all(&disc).unwrap();
    io::copy(&mut fs::File::open(esp).unwrap(), &mut f).unwrap();
    let pad = total * S - disc.len() - esp_len;
    f.write_all(&vec![0u8; pad]).unwrap();
}
