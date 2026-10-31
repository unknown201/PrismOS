//! `init`: the root process. Loads services from the ramdisk, hands out capabilities, and
//! wires them together (spec Section 3.3). Everything here is policy; the kernel only
//! knows how to start this one program.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use prism_abi::{
    CapSlot, FramebufferInfo, INIT_STACK_SIZE, INIT_STACK_TOP, PAGE_SIZE, PROGRAM_INFO_ADDR,
    PROGRAM_INFO_MAGIC, ProcFlags, ProgramInfo, Rights, fabric, slots,
};
use prism_rt::{cap, dprintln, ipc, mem, thread};

prism_rt::entry!(main);

/// A capability to hand to a child: (slot in our table, slot in the child's table, rights).
struct Grant(CapSlot, CapSlot, Rights);

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    assert_eq!(info.magic, PROGRAM_INFO_MAGIC, "bad ProgramInfo page");
    dprintln!(
        "init: {} KiB ramdisk, {} MiB pool, framebuffer {}x{}",
        info.ramdisk_len / 1024,
        info.memory_pool_frames * 4 / 1024,
        info.framebuffer.width,
        info.framebuffer.height
    );

    // Ramdisk.
    let rd_va = mem::map_frame(slots::RAMDISK, info.ramdisk_frames, Rights::READ).expect("map ramdisk");
    // SAFETY: the kernel mapped exactly ramdisk_frames pages for us, read-only.
    let rd = unsafe { core::slice::from_raw_parts(rd_va as *const u8, info.ramdisk_len as usize) };
    let archive = prism_tar::Archive::new(rd);
    let names: Vec<&str> = archive.entries().map(|e| e.name).collect();
    dprintln!("init: ramdisk contains {:?}", names);

    // The console endpoint: the console service receives on it, clients send to it.
    let console_ep = ipc::endpoint_create().expect("console endpoint");

    let console = spawn(
        &archive,
        "console",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(slots::IRQ_CONTROL, slots::IRQ_CONTROL, Rights::ALL),
            Grant(slots::IO_PORTS, slots::IO_PORTS, Rights::ALL),
            Grant(slots::FRAMEBUFFER, slots::FRAMEBUFFER, Rights::RW | Rights::MAP),
            Grant(console_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
        ],
    );
    dprintln!("init: console started (process cap {console})");

    let net_ep = ipc::endpoint_create().expect("net endpoint");
    let netd = spawn(
        &archive,
        "netd",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(slots::IRQ_CONTROL, slots::IRQ_CONTROL, Rights::ALL),
            Grant(slots::IO_PORTS, slots::IO_PORTS, Rights::ALL),
            Grant(net_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
        ],
    );
    dprintln!("init: netd started (process cap {netd})");

    let fabric_ep = ipc::endpoint_create().expect("fabric endpoint");
    let fabricd = spawn(
        &archive,
        "fabricd",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(fabric_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
            Grant(net_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
        ],
    );
    dprintln!("init: fabricd started (process cap {fabricd})");
    // Publish the console in the cluster namespace. init owns the endpoint, so init is
    // the one that names it (spec Section 3.5).
    {
        let send_side = cap::copy(0, console_ep, 0, Rights::SEND).expect("console send cap");
        match ipc::Message::new(fabric::REGISTER).bytes(b"console").cap(send_side).call(fabric_ep) {
            Ok(r) if r.label() == 0 => {}
            other => dprintln!("init: registering console failed: {:?}", other.map(|r| r.label())),
        }
    }

    let blk_ep = ipc::endpoint_create().expect("blk endpoint");
    let blkd = spawn(
        &archive,
        "blkd",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(slots::IRQ_CONTROL, slots::IRQ_CONTROL, Rights::ALL),
            Grant(slots::IO_PORTS, slots::IO_PORTS, Rights::ALL),
            Grant(blk_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
        ],
    );
    dprintln!("init: blkd started (process cap {blkd})");

    let pkgd_ep = ipc::endpoint_create().expect("pkgd endpoint");
    let pkgd = spawn(
        &archive,
        "pkgd",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
            Grant(pkgd_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
            Grant(net_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
            Grant(blk_ep, slots::ARG2, Rights::SEND | Rights::GRANT),
        ],
    );
    dprintln!("init: pkgd started (process cap {pkgd})");

    let procd_ep = ipc::endpoint_create().expect("procd endpoint");
    let procd = spawn(
        &archive,
        "procd",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
            // procd publishes a SEND copy of its own endpoint, so it needs SEND too.
            Grant(procd_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
            Grant(fabric_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
            Grant(console_ep, slots::ARG2, Rights::SEND | Rights::GRANT),
            Grant(pkgd_ep, slots::ARG3, Rights::SEND | Rights::GRANT),
            Grant(net_ep, slots::ARG4, Rights::SEND | Rights::GRANT),
        ],
    );
    dprintln!("init: procd started (process cap {procd})");

    let shell = spawn(
        &archive,
        "shell",
        &info.framebuffer,
        &[
            Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL),
            Grant(console_ep, slots::ARG0, Rights::SEND | Rights::GRANT),
            Grant(net_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
            Grant(fabric_ep, slots::ARG2, Rights::SEND | Rights::GRANT),
            Grant(procd_ep, slots::ARG3, Rights::SEND | Rights::GRANT),
            Grant(pkgd_ep, slots::ARG4, Rights::SEND | Rights::GRANT),
        ],
    );
    dprintln!("init: shell started (process cap {shell})");

    // Nothing else to do yet: park forever on a notification nobody signals. Later this
    // becomes the service supervisor loop.
    let park = ipc::notification_create().expect("park notification");
    loop {
        let _ = ipc::wait(park);
    }
}

/// Load `name` from the ramdisk into a new process, grant it capabilities, start its
/// first thread. Returns our capability to the new process.
fn spawn(archive: &prism_tar::Archive, name: &str, fb: &FramebufferInfo, grants: &[Grant]) -> CapSlot {
    let entry = archive
        .find(name)
        .unwrap_or_else(|| panic!("init: {name} not in ramdisk"));
    let elf = prism_elf::Elf::parse(entry.data).unwrap_or_else(|e| panic!("init: {name}: {e:?}"));
    let pages = elf.page_count();

    // Build the image in memory we can write, then hand the frames to the child with the
    // right permissions per page.
    let (image, image_va) = mem::alloc_mapped(pages).expect("image frames");
    // SAFETY: we just mapped `pages` writable pages at image_va.
    let image_bytes = unsafe { core::slice::from_raw_parts_mut(image_va as *mut u8, (pages * PAGE_SIZE) as usize) };
    let load_base = if elf.pie { 0x0000_0000_0040_0000 } else { elf.image_start };
    let entry_point = elf.populate(image_bytes, load_base).expect("relocate");

    let process = thread::process_create(ProcFlags::empty()).expect("process");
    let _ = thread::process_set_name(process, name);
    for page in 0..pages {
        let (r, w, x) = elf.page_perms(page);
        let mut rights = Rights::empty();
        if r {
            rights |= Rights::READ;
        }
        if w {
            rights |= Rights::WRITE;
        }
        if x {
            rights |= Rights::EXEC;
        }
        mem::map_into(process, image, load_base + page * PAGE_SIZE, rights, page, 1).expect("map image page");
    }
    // We no longer need the image in our own space.
    let _ = mem::unmap_from(0, image_va, pages);

    // Stack.
    let stack_pages = INIT_STACK_SIZE / PAGE_SIZE;
    let stack = mem::alloc_frames(stack_pages).expect("stack frames");
    mem::map_into(process, stack, INIT_STACK_TOP - INIT_STACK_SIZE, Rights::RW, 0, stack_pages).expect("map stack");

    // ProgramInfo page.
    let (info_frame, info_va) = mem::alloc_mapped(1).expect("info page");
    let pi = ProgramInfo {
        magic: PROGRAM_INFO_MAGIC,
        framebuffer: *fb,
        ramdisk_len: 0,
        ramdisk_frames: 0,
        memory_pool_frames: 0,
        args_len: 0,
        args: [0; 128],
        node_len: 0,
        node: [0; 32],
    };
    // SAFETY: fresh writable page large enough for ProgramInfo.
    unsafe { (info_va as *mut ProgramInfo).write(pi) };
    let _ = mem::unmap_from(0, info_va, 1);
    mem::map_into(process, info_frame, PROGRAM_INFO_ADDR, Rights::READ, 0, 1).expect("map info page");

    // Capabilities: the child's own process cap, then whatever we were asked to grant.
    cap::copy(process, process, slots::SELF_PROCESS, Rights::ALL).expect("self cap");
    for Grant(src, dst, rights) in grants {
        cap::copy(process, *src, *dst, *rights).unwrap_or_else(|e| panic!("init: grant {src}->{dst} for {name}: {e:?}"));
    }

    // First thread.
    let ipc_frame = mem::alloc_frames(1).expect("ipc frame");
    let t = thread::create(process, entry_point, INIT_STACK_TOP - 8, 0, ipc_frame).expect("thread");
    thread::start(t).expect("start");
    process
}
