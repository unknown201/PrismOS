//! `efi/boot/bootx64.efi` of a measured start (security review 4, M5 C;
//! docs/proposals/2026-12-23-tpm-measured-unlock.md).
//!
//! The firmware measures this program into PCR 4. It measures what starts next into PCR 9
//! through the firmware's TCG2 protocol, one event each and in this order:
//!
//! 1. `loader.efi`: the boot loader proper (rust-osdev `bootloader`, unchanged);
//! 2. `kernel-x86_64`: the kernel's whole slot;
//! 3. `ramdisk`: init and every service that runs before the store is open;
//! 4. `boot.json`, the loader's optional settings, or [`NO_SETTINGS`] when there is none.
//!
//! Then it starts the loader from the bytes it measured. PCR 9 is then
//! `extend(extend(extend(extend(0, H(1)), H(2)), H(3)), H(4))` with SHA-256, which init
//! computes from the same files (`prism_tpm::measured`) and the store's secret is sealed
//! to. With no TPM nothing is measured and nothing but the loader is read. A file that
//! cannot be read is said and not measured: a missing measurement can only make the TPM
//! keep the secret back.
//!
//! No crate: the few firmware tables it needs are read by their offsets in the UEFI
//! specification (2.10: 4.3 system table, 4.4 boot services, 9.1 loaded image, 13.4 and
//! 13.5 files; TCG EFI Protocol Specification 6.6 for HashLogExtendEvent).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

type Handle = *mut c_void;
type Status = usize;

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

const LOADED_IMAGE: Guid = Guid(0x5B1B31A1, 0x9562, 0x11d2, [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
const FILE_SYSTEM: Guid = Guid(0x964E5B22, 0x6459, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
const FILE_INFO: Guid = Guid(0x09576e92, 0x6d3f, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const DEVICE_PATH: Guid = Guid(0x09576e91, 0x6d3f, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const TCG2: Guid = Guid(0x607f766c, 0x7455, 0x42be, [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f]);

/// The PCR for what a boot loader starts (TCG PC Client Platform Firmware Profile: 8 and
/// 9 are the boot loader's).
const PCR: u32 = 9;
/// EV_IPL: "data a boot loader measured".
const EV_IPL: u32 = 0x0D;
/// Measured in place of `boot.json` when there is none.
const NO_SETTINGS: &[u8] = b"PrismOS: no boot.json";

/// A UTF-16 literal of an ASCII string, with its end.
macro_rules! w {
    ($s:literal) => {{
        const N: usize = $s.len() + 1;
        const W: [u16; N] = {
            let b = $s.as_bytes();
            let mut out = [0u16; N];
            let mut i = 0;
            while i < b.len() {
                out[i] = b[i] as u16;
                i += 1;
            }
            out
        };
        &W
    }};
}

/// The firmware's services, by their place in the boot services table.
struct Firmware {
    image: Handle,
    boot: *const u8,
    out: *mut c_void,
}

impl Firmware {
    /// Entry `index` of the boot services table (after its 24-byte header).
    unsafe fn service<F: Copy>(&self, index: usize) -> F {
        // SAFETY: the table is the firmware's, alive until ExitBootServices; `F` is the
        // function pointer type of that entry.
        unsafe { core::ptr::read(self.boot.add(24 + 8 * index) as *const F) }
    }

    fn say(&self, text: &str) {
        for b in text.bytes().chain(*b"\r\n") {
            serial(b);
        }
        if self.out.is_null() {
            return;
        }
        // (The screen: a few characters at a time through OutputString.)
        let mut buf = [0u16; 64];
        let mut n = 0;
        let flush = |buf: &mut [u16; 64], n: &mut usize| {
            buf[*n] = 0;
            // SAFETY: SimpleTextOutput's second entry is OutputString(this, string).
            unsafe {
                let f: extern "efiapi" fn(*mut c_void, *const u16) -> Status = core::ptr::read((self.out as *const u8).add(8) as *const _);
                f(self.out, buf.as_ptr());
            }
            *n = 0;
        };
        for b in text.bytes().chain(*b"\r\n") {
            buf[n] = b as u16;
            n += 1;
            if n == 63 {
                flush(&mut buf, &mut n);
            }
        }
        flush(&mut buf, &mut n);
    }

    fn protocol(&self, handle: Handle, guid: &Guid) -> Option<*mut u8> {
        let mut p: *mut c_void = null_mut();
        // SAFETY: entry 16 is HandleProtocol(handle, guid, interface).
        let s = unsafe { self.service::<extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status>(16)(handle, guid, &mut p) };
        (s == 0 && !p.is_null()).then_some(p as *mut u8)
    }

    fn locate(&self, guid: &Guid) -> Option<*mut u8> {
        let mut p: *mut c_void = null_mut();
        // SAFETY: entry 37 is LocateProtocol(guid, registration, interface).
        let s = unsafe { self.service::<extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status>(37)(guid, null_mut(), &mut p) };
        (s == 0 && !p.is_null()).then_some(p as *mut u8)
    }

    fn alloc(&self, bytes: usize) -> Option<*mut u8> {
        let mut p: *mut c_void = null_mut();
        // SAFETY: entry 5 is AllocatePool(type, size, buffer); 2 is loader data.
        let s = unsafe { self.service::<extern "efiapi" fn(u32, usize, *mut *mut c_void) -> Status>(5)(2, bytes.max(1), &mut p) };
        (s == 0 && !p.is_null()).then_some(p as *mut u8)
    }

    fn free(&self, p: *mut u8) {
        // SAFETY: entry 6 is FreePool(buffer), of a buffer `alloc` gave.
        unsafe { self.service::<extern "efiapi" fn(*mut c_void) -> Status>(6)(p as *mut c_void) };
    }
}

/// A character on the first serial port (what the tests read): at most a short wait for
/// its transmitter.
fn serial(b: u8) {
    // SAFETY: port I/O on COM1, which a start stage owns; nothing else runs.
    unsafe {
        for _ in 0..100_000 {
            let status: u8;
            core::arch::asm!("in al, dx", in("dx") 0x3FDu16, out("al") status, options(nomem, nostack, preserves_flags));
            if status & 0x20 != 0 {
                break;
            }
        }
        core::arch::asm!("out dx, al", in("dx") 0x3F8u16, in("al") b, options(nomem, nostack, preserves_flags));
    }
}

/// The device path of `name` on `device`: the device's own path, a file node, the end.
/// LoadImage is given it with the loader's bytes: firmware (edk2 of 2026) refuses a
/// program from memory that says nothing of where it came from (EFI_INVALID_PARAMETER).
fn file_path(fw: &Firmware, device: Handle, name: &[u16]) -> Option<*mut c_void> {
    let base = fw.protocol(device, &DEVICE_PATH)?;
    // SAFETY: a device path is nodes of (type, subtype, 16-bit length) up to the end node
    // (0x7F, 0xFF); the firmware's is well formed, and the walk stops at a node too short.
    unsafe {
        let mut at = 0usize;
        loop {
            let (kind, sub) = (*base.add(at), *base.add(at + 1));
            let len = u16::from_le_bytes([*base.add(at + 2), *base.add(at + 3)]) as usize;
            if kind == 0x7F && sub == 0xFF {
                break;
            }
            if len < 4 || at > 4096 {
                return None;
            }
            at += len;
        }
        let node = 4 + 2 * name.len();
        let out = fw.alloc(at + node + 4)?;
        core::ptr::copy_nonoverlapping(base, out, at);
        // A media device path's file path node (type 4, subtype 4): the name, with its end.
        *out.add(at) = 4;
        *out.add(at + 1) = 4;
        core::ptr::copy_nonoverlapping((node as u16).to_le_bytes().as_ptr(), out.add(at + 2), 2);
        core::ptr::copy_nonoverlapping(name.as_ptr() as *const u8, out.add(at + 4), 2 * name.len());
        core::ptr::copy_nonoverlapping([0x7Fu8, 0xFF, 4, 0].as_ptr(), out.add(at + node), 4);
        Some(out as *mut c_void)
    }
}

/// A file of the volume `root`, whole, in a buffer of the firmware's pool.
fn read(fw: &Firmware, root: *mut u8, name: &[u16]) -> Option<(*mut u8, usize)> {
    // SAFETY: `root` is a file protocol (13.5): Open at 8, Close at 16, Read at 32,
    // GetInfo at 64; the buffers are ours and as large as said.
    unsafe {
        let open: extern "efiapi" fn(*mut u8, *mut *mut u8, *const u16, u64, u64) -> Status = core::ptr::read(root.add(8) as *const _);
        let mut file: *mut u8 = null_mut();
        if open(root, &mut file, name.as_ptr(), 1, 0) != 0 || file.is_null() {
            return None;
        }
        let close: extern "efiapi" fn(*mut u8) -> Status = core::ptr::read(file.add(16) as *const _);
        let info: extern "efiapi" fn(*mut u8, *const Guid, *mut usize, *mut u8) -> Status = core::ptr::read(file.add(64) as *const _);
        let get: extern "efiapi" fn(*mut u8, *mut usize, *mut u8) -> Status = core::ptr::read(file.add(32) as *const _);
        // (The file's facts: its size is the second 64-bit word.)
        let mut facts = [0u64; 64];
        let mut facts_len = core::mem::size_of_val(&facts);
        if info(file, &FILE_INFO, &mut facts_len, facts.as_mut_ptr() as *mut u8) != 0 {
            close(file);
            return None;
        }
        let size = facts[1] as usize;
        let Some(buf) = fw.alloc(size) else {
            close(file);
            return None;
        };
        let mut got = size;
        let s = get(file, &mut got, buf);
        close(file);
        if s != 0 || got != size {
            fw.free(buf);
            return None;
        }
        Some((buf, size))
    }
}

/// Extend PCR 9 with `data`, logged under `what`.
fn measure(tcg: *mut u8, data: *const u8, len: usize, what: &[u8]) -> bool {
    // EFI_TCG2_EVENT, packed: Size, then HeaderSize, HeaderVersion, PCRIndex, EventType,
    // then the event's own bytes (here: the file's name).
    let mut event = [0u8; 18 + 32];
    let n = what.len().min(32);
    event[0..4].copy_from_slice(&((18 + n) as u32).to_le_bytes());
    event[4..8].copy_from_slice(&14u32.to_le_bytes());
    event[8..10].copy_from_slice(&1u16.to_le_bytes());
    event[10..14].copy_from_slice(&PCR.to_le_bytes());
    event[14..18].copy_from_slice(&EV_IPL.to_le_bytes());
    event[18..18 + n].copy_from_slice(&what[..n]);
    // SAFETY: the TCG2 protocol's third entry is HashLogExtendEvent(this, flags, data,
    // length, event); `data` is `len` bytes.
    unsafe {
        let f: extern "efiapi" fn(*mut u8, u64, u64, u64, *const u8) -> Status = core::ptr::read(tcg.add(16) as *const _);
        f(tcg, 0, data as u64, len as u64, event.as_ptr()) == 0
    }
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: Handle, system: *const u8) -> Status {
    // SAFETY: the system table (4.3): the console's output protocol at 64, the boot
    // services at 96.
    let fw = unsafe { Firmware { image, out: core::ptr::read(system.add(64) as *const *mut c_void), boot: core::ptr::read(system.add(96) as *const *const u8) } };
    // The volume this program was started from.
    let Some(mine) = fw.protocol(image, &LOADED_IMAGE) else { return fail(&fw, "no loaded-image protocol for this program") };
    // SAFETY: the loaded image protocol (9.1): DeviceHandle at 24.
    let device = unsafe { core::ptr::read(mine.add(24) as *const Handle) };
    let Some(fs) = fw.protocol(device, &FILE_SYSTEM) else { return fail(&fw, "the volume this program came from has no file system") };
    let mut root: *mut u8 = null_mut();
    // SAFETY: the simple file system protocol (13.4): OpenVolume at 8.
    let opened = unsafe {
        let f: extern "efiapi" fn(*mut u8, *mut *mut u8) -> Status = core::ptr::read(fs.add(8) as *const _);
        f(fs, &mut root)
    };
    if opened != 0 || root.is_null() {
        return fail(&fw, "the boot volume could not be opened");
    }
    let Some((loader, loader_len)) = read(&fw, root, w!("loader.efi")) else { return fail(&fw, "loader.efi could not be read") };

    match fw.locate(&TCG2) {
        None => fw.say("prism-boot: no TPM: nothing is measured"),
        Some(tcg) => {
            let mut done = measure(tcg, loader, loader_len, b"loader.efi");
            for (name, label) in [(&w!("kernel-x86_64")[..], &b"kernel-x86_64"[..]), (&w!("ramdisk")[..], &b"ramdisk"[..])] {
                match read(&fw, root, name) {
                    Some((data, len)) => {
                        done &= measure(tcg, data, len, label);
                        fw.free(data);
                    }
                    None => {
                        done = false;
                        fw.say("prism-boot: a file to measure could not be read");
                    }
                }
            }
            done &= match read(&fw, root, w!("boot.json")) {
                Some((data, len)) => {
                    let m = measure(tcg, data, len, b"boot.json");
                    fw.free(data);
                    m
                }
                None => measure(tcg, NO_SETTINGS.as_ptr(), NO_SETTINGS.len(), b"boot.json (none)"),
            };
            fw.say(if done { "prism-boot: loader, kernel, ramdisk and settings measured into PCR 9" } else { "prism-boot: NOT everything was measured into PCR 9: the TPM will keep the store's secret back" });
        }
    }

    // The loader, from the bytes that were measured; it finds its files on the volume
    // this program came from.
    let path = file_path(&fw, device, w!("\\loader.efi")).unwrap_or(null_mut());
    let mut child: Handle = null_mut();
    // SAFETY: entry 22 is LoadImage(boot policy, parent, device path, source, size, image).
    let s = unsafe { fw.service::<extern "efiapi" fn(u8, Handle, *mut c_void, *mut u8, usize, *mut Handle) -> Status>(22)(0, image, path, loader, loader_len, &mut child) };
    if s != 0 || child.is_null() {
        // The firmware's reason (the low byte of its status, the high bit apart).
        let digits = b"0123456789abcdef";
        let mut text = *b"prism-boot: LoadImage status 0x__ (high bit _), loader bytes 0x________";
        text[31] = digits[(s >> 4 & 0xF) as usize];
        text[32] = digits[(s & 0xF) as usize];
        text[44] = digits[(s >> 63 & 1) as usize];
        for i in 0..8 {
            text[63 + i] = digits[(loader_len >> (28 - 4 * i) & 0xF) as usize];
        }
        fw.say(core::str::from_utf8(&text).unwrap_or("prism-boot: LoadImage failed"));
        return fail(&fw, "the firmware did not take loader.efi as a program");
    }
    let Some(theirs) = fw.protocol(child, &LOADED_IMAGE) else { return fail(&fw, "no loaded-image protocol for the loader") };
    // SAFETY: as above; an image loaded from memory has no device, and is given ours.
    unsafe { core::ptr::write(theirs.add(24) as *mut Handle, device) };
    fw.free(loader);
    // SAFETY: entry 23 is StartImage(image, exit data size, exit data).
    let s = unsafe { fw.service::<extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> Status>(23)(child, null_mut(), null_mut()) };
    // (The loader does not come back when it started a kernel.)
    fw.say("prism-boot: the loader came back");
    s
}

/// Nothing can be started: said, and the firmware goes on to its next boot entry.
fn fail(fw: &Firmware, why: &str) -> Status {
    fw.say("prism-boot: this machine cannot be started from here:");
    fw.say(why);
    let _ = fw.image;
    // EFI_LOAD_ERROR.
    1 | 1 << 63
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    for b in *b"prism-boot: panic\r\n" {
        serial(b);
    }
    loop {
        core::hint::spin_loop();
    }
}
