//! `init`: the root process and service supervisor (spec Sections 3.3 and 5.6).
//!
//! Boot: load the core services, hand out capabilities, wire them together, publish the
//! console. The store (`casd`) comes up early; from then on a service runs the binary the
//! store has installed for it (`program:<name> installed`, so a package update survives a
//! reboot), unless a new flash brought a boot image the store has not seen. Afterwards:
//! serve the `svc` protocol (restart a service in place with a new binary, roll back when it
//! dies inside the trial window, also in the store, restart a crashed service, reboot the
//! node) and watch service exits.
//!
//! Setup mode (setup proposal S3, S6): a node without its cluster secret (no host file, a
//! blank or locked pool, or a disk without PrismOS) starts only what setup needs: the
//! console and shell, netd, fabricd (silent: it has no key), blkd and casd (waiting), and
//! webd in setup mode on the node's own address. The setup page creates a cluster, joins
//! one, unlocks the pool or installs PrismOS on the disk; once casd has the secret the boot
//! goes on as with a host file.

#![no_std]
#![no_main]

extern crate alloc;

mod credentials;
mod host;
mod install;
mod tpm;

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::svc::ROLLBACK_MS;
use prism_abi::{
    CapSlot, FramebufferInfo, INIT_STACK_SIZE, INIT_STACK_TOP, PAGE_SIZE, PROGRAM_INFO_ADDR,
    PROGRAM_INFO_MAGIC, ProcFlags, ProgramInfo, Rights, auth, blk, fabric, slots, store, svc,
};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

/// authd's endpoint (for the admin check on `svc reboot`).
static AUTHD: Mutex<CapSlot> = Mutex::new(0);
static BLOCK: Mutex<CapSlot> = Mutex::new(0);
static LIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// pkgd's endpoint and the host's install manifest, for [`host_install_thread`].
static HOST_INSTALL: Mutex<Option<(CapSlot, Vec<u8>)>> = Mutex::new(None);
/// sharefsd's endpoint: the host's share credentials go to it whenever it starts.
static SHARE: Mutex<CapSlot> = Mutex::new(0);
/// The host's fallback (`opt/prism/linux-instance` = 0): one node-wide linuxd. Otherwise
/// every Linux program has a linuxd instance of its own and there is none to start.
static LINUX_FALLBACK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// A ZFS pool is on the block service's write list (the owner's `zfs-writable`).
static ZFS_WRITTEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The services init wires but starts only when their package is installed (minimal-base
/// proposal 2.1): in the store (`program:<name>`) or bundled in the ramdisk. Their endpoints
/// exist either way, so procd's slots do not move; `svc start <name>` starts one later (pkgd,
/// after installing it). Only these names: a package cannot bring a privileged service init
/// does not know.
const OPTIONAL: [&str; 4] = ["linuxd", "sharefsd", "gpud", "detectd"];

/// An optional service not started (not installed), with the grants it would get.
struct Pending {
    name: String,
    args: String,
    grants: Vec<Grant>,
}

/// A capability to hand to a child: (slot in our table, slot in the child's table, rights).
#[derive(Clone)]
struct Grant(CapSlot, CapSlot, Rights);

struct Service {
    name: String,
    /// Its arguments (`setup` for setup mode's webd).
    args: String,
    process: CapSlot,
    grants: Vec<Grant>,
    /// The binary now running, and the one before it (for rollback) while on trial.
    current: Vec<u8>,
    previous: Option<Vec<u8>>,
    trial_until: u64,
    generation: u32,
    state: &'static str,
}

struct Supervisor {
    services: Vec<Service>,
    /// Optional services waiting for their package.
    pending: Vec<Pending>,
    /// The boot ramdisk (mapped read-only for init's lifetime).
    ramdisk: &'static [u8],
    framebuffer: FramebufferInfo,
    exit_ntf: CapSlot,
    /// casd's endpoint once it answered.
    store: Option<CapSlot>,
    /// casd's endpoint and the host's pool secret, sent to every new casd instance.
    casd: Option<(CapSlot, Vec<u8>)>,
    /// fabricd's endpoint and the same secret: every new fabricd instance gets it first, so
    /// its datagrams are sealed with the cluster key.
    fabric: Option<(CapSlot, Vec<u8>)>,
    /// netd's endpoint and the same secret: the internal network's frames between nodes
    /// are sealed with it (gateway proposal G2).
    net: Option<(CapSlot, Vec<u8>)>,
    /// procd's endpoint: after netd restarts, procd brings its interfaces up again.
    procd: Option<CapSlot>,
}

static SUP: Mutex<Option<Supervisor>> = Mutex::new(None);
/// casd's answer for an encrypted pool without the right secret (EACCES).
const LOCKED: u64 = 13;
const BIT_EXIT: u64 = 1 << 0;
const BIT_TIMER: u64 = 1 << 1;

/// Before the machine restarts or turns off: the share service commits what was written
/// to ZFS pools and hands them back (`share::QUIESCE`), so that the next system to see
/// the disks, this one or another, finds them exported.
fn quiesce_shares() {
    // Only a machine that writes a pool asks: one that does not has nothing to hand back,
    // and its restart does not wait for the share service (which may be waiting itself,
    // for a file server that does not answer).
    if !ZFS_WRITTEN.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if *SHARE.lock() == 0 {
        return;
    }
    // The call goes from a thread of its own and is waited for at most QUIESCE_MS: a share
    // service that never answers must not keep the machine from restarting or turning off,
    // nor init from serving (review 3, M6).
    let Ok(ntf) = ipc::notification_create() else { return };
    if thread::spawn(quiesce_thread, ntf as u64).is_err() {
        return;
    }
    let _ = ipc::timer_set(ntf, QUIESCE_MS, QUIESCE_LATE);
    match ipc::wait(ntf) {
        Ok(bits) if bits & QUIESCE_DONE != 0 => {
            let n = QUIESCED.load(core::sync::atomic::Ordering::Relaxed);
            if n != 0 {
                dprintln!("init: {n} ZFS pool(s) handed back");
            }
        }
        _ => dprintln!("init: the share service did not hand its ZFS pools back in {} s: going on", QUIESCE_MS / 1000),
    }
}

/// How long a restart or power-off waits for the share service to hand ZFS pools back.
const QUIESCE_MS: u64 = 30_000;
const QUIESCE_DONE: u64 = 1;
const QUIESCE_LATE: u64 = 2;
/// Pools the share service said it handed back.
static QUIESCED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

extern "C" fn quiesce_thread(ntf: u64) -> ! {
    let share_ep = *SHARE.lock();
    if let Ok(r) = ipc::Message::new(prism_abi::share::QUIESCE).call(share_ep)
        && r.label() == 0
    {
        QUIESCED.store(r.word(0), core::sync::atomic::Ordering::Relaxed);
    }
    let _ = ipc::signal(ntf as CapSlot, QUIESCE_DONE);
    // Done: it waits on a notification of its own, which nothing signals.
    let idle = ipc::notification_create().unwrap_or(0);
    loop {
        if idle == 0 || ipc::wait(idle).is_err() {
            prism_rt::sys::yield_now();
        }
    }
}

/// How long a restart or power-off waits for the programs to be ended, and then for the
/// store to say everything is on the disk.
const STOP_MS: u64 = 25_000;
const DURABLE_MS: u64 = 30_000;
const DOWN_DONE: u64 = 1;
const DOWN_LATE: u64 = 2;
/// What the helper thread found: programs ended, or 1 for a store made durable.
static DOWN_RESULT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// One step of going down, from a thread of its own so that a service that never answers
/// cannot keep the machine from restarting or turning off (as with the shares): `step` 0
/// asks procd to end every program, 1 asks the store to commit and the disk to flush.
extern "C" fn down_thread(arg: u64) -> ! {
    let (ntf, step) = ((arg >> 8) as CapSlot, arg & 0xFF);
    if step == 0 {
        let procd = SUP.lock().as_ref().and_then(|s| s.procd);
        if let Some(ep) = procd
            && let Ok(r) = ipc::Message::new(prism_abi::procd::SHUTDOWN).call(ep)
            && r.label() == 0
        {
            DOWN_RESULT.store(r.word(0), core::sync::atomic::Ordering::Relaxed);
        }
    } else {
        let store = SUP.lock().as_ref().and_then(|s| s.store);
        let committed = match store {
            Some(ep) => matches!(ipc::Message::new(store::DURABLE).call(ep), Ok(r) if r.label() == 0),
            None => false,
        };
        // What the store wrote is on the disk's own stable storage too.
        let flushed = matches!(ipc::Message::new(blk::FLUSH).call(*BLOCK.lock()), Ok(r) if r.label() == 0);
        DOWN_RESULT.store((committed as u64) | (flushed as u64) << 1, core::sync::atomic::Ordering::Relaxed);
    }
    let _ = ipc::signal(ntf, DOWN_DONE);
    let idle = ipc::notification_create().unwrap_or(0);
    loop {
        if idle == 0 || ipc::wait(idle).is_err() {
            prism_rt::sys::yield_now();
        }
    }
}

/// Run one step of `down_thread` and wait for it at most `ms`: its result, or None.
fn down_step(step: u64, ms: u64) -> Option<u64> {
    DOWN_RESULT.store(0, core::sync::atomic::Ordering::Relaxed);
    let ntf = ipc::notification_create().ok()?;
    thread::spawn(down_thread, (ntf as u64) << 8 | step).ok()?;
    let _ = ipc::timer_set(ntf, ms, DOWN_LATE);
    match ipc::wait(ntf) {
        Ok(bits) if bits & DOWN_DONE != 0 => Some(DOWN_RESULT.load(core::sync::atomic::Ordering::Relaxed)),
        _ => None,
    }
}

/// Before the machine restarts or turns off, in this order: the programs are ended (so
/// nothing writes any more and their files are closed), the shares hand their pools back,
/// the store commits and the disk flushes. Each step has its time and the machine goes
/// down whatever a step did: a restart that waits for ever is worse than one that does
/// what a power cut does, which the store is built to take.
fn wind_down() {
    match down_step(0, STOP_MS) {
        Some(n) => dprintln!("init: {n} program(s) ended"),
        None => dprintln!("init: procd did not end the programs in {} s: going on", STOP_MS / 1000),
    }
    quiesce_shares();
    match down_step(1, DURABLE_MS) {
        Some(3) => dprintln!("init: the store is committed and the disk flushed"),
        Some(r) => dprintln!("init: the store {} and the disk {}: going on", if r & 1 != 0 { "is committed" } else { "did not commit" }, if r & 2 != 0 { "is flushed" } else { "did not flush" }),
        None => dprintln!("init: the store did not commit in {} s: going on", DURABLE_MS / 1000),
    }
}

/// A moment for the last lines said to leave by the serial port.
fn last_words() {
    let until = prism_rt::sys::uptime_ms() + 300;
    while prism_rt::sys::uptime_ms() < until {
        prism_rt::sys::yield_now();
    }
}

/// Turn the machine off (returns only where it cannot be), once the last lines said have
/// had a moment to leave by the serial port.
fn power_off() {
    wind_down();
    last_words();
    let _ = prism_rt::sys::syscall2(prism_abi::Syscall::Reboot, slots::POWER as u64, 1);
}

/// The power button: pressed, the node turns off (as `svc poweroff`). The button is ACPI's
/// fixed one: an interrupt, a status bit to read and clear, an enable bit to set.
extern "C" fn power_button_thread(_arg: u64) -> ! {
    use prism_abi::Syscall;
    use prism_rt::sys::{syscall2, syscall3, syscall4};
    const BUTTON: u64 = 1 << 8;
    let ntf = ipc::notification_create().expect("power button notification");
    // Nothing to watch: asleep for good (nothing signals the notification).
    let park = || -> ! {
        loop {
            let _ = ipc::wait(ntf);
        }
    };
    let info = syscall2(Syscall::Reboot, slots::POWER as u64, 2);
    if info <= 0 {
        park();
    }
    let (irq, port, half) = (info as u64 & 0xFFFF, info as u64 >> 16 & 0xFFFF, (info as u64 >> 32 & 0xFF) / 2);
    let bound = syscall4(Syscall::IrqBind, slots::IRQ_CONTROL as u64, irq, ntf as u64, 1);
    if bound < 0 {
        dprintln!("init: the power button's interrupt ({irq}) could not be taken; the button does nothing");
        park();
    }
    let read = |p: u64| syscall3(Syscall::IoPortIn, slots::IO_PORTS as u64, p, 2) as u64;
    let write = |p: u64, v: u64| {
        let _ = syscall4(Syscall::IoPortOut, slots::IO_PORTS as u64, p, 2, v);
    };
    // What is pending is forgotten (a press that turned the machine on), then only the
    // button is asked for.
    write(port, read(port));
    write(port + half, BUTTON);
    loop {
        let _ = ipc::wait(ntf);
        let status = read(port);
        write(port, status);
        let _ = prism_rt::sys::syscall1(Syscall::IrqAck, bound as u64);
        if status & BUTTON != 0 {
            dprintln!("init: the power button was pressed: turning this node off");
            power_off();
            dprintln!("init: this machine cannot be turned off from here (no ACPI S5)");
        }
    }
}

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

    let rd_va = mem::map_frame(slots::RAMDISK, info.ramdisk_frames, Rights::READ).expect("map ramdisk");
    // SAFETY: the kernel mapped exactly ramdisk_frames pages for us, read-only.
    let rd: &'static [u8] = unsafe { core::slice::from_raw_parts(rd_va as *const u8, info.ramdisk_len as usize) };
    let archive = prism_tar::Archive::new(rd);

    let exit_ntf = ipc::notification_create().expect("exit notification");
    *SUP.lock() = Some(Supervisor {
        services: Vec::new(),
        pending: Vec::new(),
        ramdisk: rd,
        framebuffer: info.framebuffer,
        exit_ntf,
        store: None,
        casd: None,
        fabric: None,
        net: None,
        procd: None,
    });
    // Exits are watched from the start: a service that dies during boot is restarted.
    thread::spawn(watch_thread, exit_ntf as u64).expect("watch thread");

    // Endpoints are owned here, so a restarted service picks up the same clients.
    let console_ep = ipc::endpoint_create().expect("console endpoint");
    let net_ep = ipc::endpoint_create().expect("net endpoint");
    let fabric_ep = ipc::endpoint_create().expect("fabric endpoint");
    let blk_ep = ipc::endpoint_create().expect("blk endpoint");
    *BLOCK.lock() = blk_ep;
    let pkgd_ep = ipc::endpoint_create().expect("pkgd endpoint");
    let procd_ep = ipc::endpoint_create().expect("procd endpoint");
    SUP.lock().as_mut().unwrap().procd = Some(procd_ep);
    let svc_ep = ipc::endpoint_create().expect("svc endpoint");
    let linux_ep = ipc::endpoint_create().expect("linux endpoint");
    let share_ep = ipc::endpoint_create().expect("share endpoint");
    let fs_ep = ipc::endpoint_create().expect("fs endpoint");
    let gpu_ep = ipc::endpoint_create().expect("gpu endpoint");
    let detect_ep = ipc::endpoint_create().expect("detect endpoint");
    let auth_ep = ipc::endpoint_create().expect("auth endpoint");
    *AUTHD.lock() = auth_ep;

    let pool = Grant(slots::MEMORY_POOL, slots::MEMORY_POOL, Rights::ALL);
    let hw = [
        Grant(slots::IRQ_CONTROL, slots::IRQ_CONTROL, Rights::ALL),
        Grant(slots::IO_PORTS, slots::IO_PORTS, Rights::ALL),
    ];

    // The cluster secret, if the host supplies one (QEMU `-fw_cfg name=opt/prism/pool-key`):
    // it encrypts the store and the fabric between nodes.
    let key = fw_cfg_file("opt/prism/pool-key").map(|k| k.trim_ascii_end().to_vec()).unwrap_or_default();
    if !key.is_empty() {
        dprintln!("init: cluster secret from the host ({} bytes)", key.len());
    }
    start_service(&archive, "console", "", &[
        pool.clone(), hw[0].clone(), hw[1].clone(),
        Grant(slots::FRAMEBUFFER, slots::FRAMEBUFFER, Rights::RW | Rights::MAP),
        Grant(console_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
    ]);
    // Rules that are logged only until `strict` names them (review 4, M9 and M10). netd
    // starts before the disks do: for it the word is the hypervisor's alone.
    let strict_early = fw_cfg_file("opt/prism/strict").and_then(|v| String::from_utf8(v).ok()).map(|v| alloc::format!("strict={}", v.trim())).unwrap_or_default();
    start_service(&archive, "netd", &strict_early, &[
        pool.clone(), hw[0].clone(), hw[1].clone(),
        // DERIVE: netd mints badged copies (outbound-only, one per workload interface).
        Grant(net_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT | Rights::DERIVE),
    ]);
    start_service(&archive, "fabricd", "", &[
        pool.clone(),
        Grant(fabric_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
        Grant(net_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
    ]);
    // fabricd says nothing on the network until it knows whether to seal: it learns once the
    // store has opened with the secret (in setup mode, once setup gives one).
    // Publish the console in the cluster namespace: init owns the endpoint, so init names it.
    {
        // DERIVE: fabricd delivers each remote request with its caller's badge.
        let send_side = cap::copy(0, console_ep, 0, Rights::SEND | Rights::DERIVE).expect("console send cap");
        match ipc::Message::new(fabric::REGISTER).bytes(b"console").cap(send_side).call(fabric_ep) {
            Ok(r) if r.label() == 0 => {}
            other => dprintln!("init: registering console failed: {:?}", other.map(|r| r.label())),
        }
    }
    start_service(&archive, "blkd", "", &[
        pool.clone(), hw[0].clone(), hw[1].clone(),
        Grant(blk_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
    ]);
    // Block capabilities reach only the partitions their holder owns: the store's two for
    // casd, the ESP (kernel updates) for pkgd.
    let blk_store = cap::mint(0, blk_ep, 0, Rights::SEND | Rights::GRANT, blk::badge(&[blk::PART_META, blk::PART_DATA])).expect("store blk cap");
    let blk_esp = cap::mint(0, blk_ep, 0, Rights::SEND | Rights::GRANT, blk::badge(&[blk::PART_ESP])).expect("esp blk cap");
    SUP.lock().as_mut().unwrap().casd = Some((fs_ep, key.clone()));
    start_service(&archive, "casd", "", &[
        pool.clone(),
        // casd's timer thread calls its own endpoint, so it needs SEND too.
        Grant(fs_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
        Grant(blk_store, slots::ARG1, Rights::SEND | Rights::GRANT),
        // Backups go to other nodes' stores through the fabric (a service's badge: it
        // registers no name, so it cannot take one over).
        Grant(cap::mint(0, fabric_ep, 0, Rights::SEND | Rights::GRANT, fabric::service(0)).expect("casd fabric cap"), slots::ARG2, Rights::SEND | Rights::GRANT),
        // What the store refuses people goes to the audit trail.
        Grant(auth_ep, slots::ARG3, Rights::SEND),
    ]);
    // casd's first message is the secret; it answers once its pool is mounted, or says why
    // not: blank partitions and no secret, an encrypted pool and no (right) secret, no
    // PrismOS on the disk. Then the node is in setup mode until the setup page gives it one.
    // A machine no host gives the secret to asks its TPM for it (roadmap Section 6.2),
    // unless it is set to wait for a person. `opt/prism/tpm-keep` = 1 (tests): the host's
    // secret is treated as a person's, and so sealed.
    let by_person = host::setting("unlock").as_deref().map(|t| t.trim_ascii()) == Some(b"person");
    let from_host = !key.is_empty() && fw_cfg_file("opt/prism/tpm-keep").as_deref().map(|t| t.trim_ascii()) != Some(b"1");
    let from_tpm = if key.is_empty() && !by_person { tpm::unlock() } else { None };
    let key = from_tpm.clone().unwrap_or(key);
    let key = match prism_store::Store(fs_ep).unlock(&key) {
        Ok(()) => key,
        Err(e) if matches!(e.errno, store::EBLANK | LOCKED | store::ENODISK) => {
            let mut state = match e.errno {
                store::EBLANK => State::Blank,
                store::ENODISK => State::NoDisk,
                _ => State::Locked,
            };
            if state == State::NoDisk {
                let r = ipc::Message::new(blk::STAGE).call(blk_ep).expect("live RAM disk");
                assert_eq!(r.label(), 0, "cannot stage live setup");
                install::install(blk_ep, &archive, rd).expect("prepare live RAM disk");
                LIVE.store(true, core::sync::atomic::Ordering::Relaxed);
                state = State::Blank;
                dprintln!("init: live setup in RAM; target disk is untouched until Finish and install");
            }
            dprintln!("init: setup mode ({}): open the setup page (the console shows its address and code)", state.text(blk_ep));
            // No cluster key yet: fabricd takes part in no cluster (sends nothing, drops what
            // other nodes send) until setup gives one (Josh: "a node without a key can only
            // join the network in setup mode").
            send_fabric_key(fabric_ep, &[]);
            let own = ipc::endpoint_create().expect("setup webd endpoint");
            let svc_cap = cap::mint(0, svc_ep, 0, Rights::SEND | Rights::GRANT, svc::SETUP_BADGE).expect("setup svc cap");
            let auth_cap = cap::mint(0, auth_ep, 0, Rights::SEND | Rights::GRANT, auth::badge(auth::P_CONSOLE, 0)).expect("setup auth cap");
            start_service(&archive, "webd", "setup", &[
                pool.clone(),
                Grant(own, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT | Rights::DERIVE),
                // The node's own address (unbadged): the setup page is there, not on a workload's.
                Grant(net_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
                Grant(cap::mint(0, fabric_ep, 0, Rights::SEND | Rights::GRANT, fabric::service(0)).expect("setup webd fabric cap"), slots::ARG2, Rights::SEND | Rights::GRANT),
                // Where the interface (the workload) ends up, for the page's last step.
                Grant(procd_ep, slots::ARG3, Rights::SEND | Rights::GRANT),
                Grant(svc_cap, slots::ARG5, Rights::SEND | Rights::GRANT),
                Grant(fs_ep, slots::ARG6, Rights::SEND | Rights::GRANT),
                // The banner goes to the console (the screen and the serial line).
                Grant(console_ep, slots::ARG7, Rights::SEND | Rights::GRANT),
                // As the console: the code it hands out stands for physical access.
                Grant(auth_cap, slots::AUTH, Rights::SEND | Rights::GRANT),
                Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
                // The unlock record on the ESP (setup proposal S4): key slots and the
                // interface's certificate, for a passkey to unlock a locked node.
                Grant(blk_esp, slots::AUTH + 1, Rights::SEND | Rights::GRANT),
            ]);
            setup_mode(svc_ep, fs_ep, blk_ep, &archive, rd, state)
        }
        Err(e) => {
            dprintln!("init: the store stays closed ({e})");
            key
        }
    };
    // A secret that came from a person (the setup or unlock page) is given to the TPM to
    // keep, so that the next start needs nobody; `unlock = person` keeps no slot.
    // Whether a person unlocks is remembered inside the store too (review 4, M5): the
    // host record is a plain file, and a deleted line there made the machine seal the
    // secret to its TPM at the next unlock.
    let by_person = unlock_by_person(fs_ep, by_person, from_tpm.is_some());
    // And whether this machine ever sealed its secret to a measured kernel (review 4, M5
    // C): from then on it seals no slot that names no kernel, and one that opened is
    // somebody's older boot partition put back.
    let measured_only = !key.is_empty() && unlock_measured(fs_ep);
    let downgraded = measured_only && from_tpm.is_some() && tpm::opened_unmeasured();
    if downgraded {
        dprintln!("init: WARNING: the TPM unlocked this machine from a slot that names no kernel, and this machine seals its secret only to a measured kernel: somebody put an older boot partition back. Nothing vouches for the kernel that is running");
    }
    if by_person {
        tpm::forget("unlock = person");
    } else if downgraded {
        tpm::forget("a slot that names no kernel");
    } else if !from_host && !key.is_empty() && (from_tpm.as_ref() != Some(&key) || tpm::opened_ahead()) {
        // (A slot sealed ahead opened: sealed afresh to what the TPM now reports, and the
        // counter moves on.)
        if tpm::keep(&key, measured_only) == tpm::Kept::Measured && !measured_only {
            match prism_store::Store(fs_ep).create(&[UNLOCK_MEASURED], None, false) {
                Ok(_) => dprintln!("init: from now on this machine seals its secret only to a measured kernel (remembered in the store)"),
                Err(e) => dprintln!("init: the store did not take the note that this machine seals to a measured kernel ({e}): a boot partition without the first stage would get the first kind of slot again"),
            }
        }
    }
    // The secret was unsealed, or sealed, for the one time of this start.
    tpm::close();
    if fw_cfg_file("opt/prism/tpm-unseal-again").as_deref().map(|t| t.trim_ascii()) == Some(b"1") {
        tpm::unseal_again();
    }
    if fw_cfg_file("opt/prism/boot-files").as_deref().map(|t| t.trim_ascii()) == Some(b"1") {
        tpm::say_boot_files();
    }
    {
        let mut g = SUP.lock();
        let s = g.as_mut().unwrap();
        s.casd = Some((fs_ep, key.clone()));
        s.fabric = Some((fabric_ep, key.clone()));
        s.net = Some((net_ep, key.clone()));
    }
    send_fabric_key(fabric_ep, &key);
    send_net_key(net_ep, &key);
    match prism_store::Store(fs_ep).info() {
        Ok(_) => {
            SUP.lock().as_mut().unwrap().store = Some(fs_ep);
            // One store for the machine: other nodes reach this one as `store@<node>`.
            if let Ok(send_side) = cap::copy(0, fs_ep, 0, Rights::SEND | Rights::DERIVE) {
                match ipc::Message::new(fabric::REGISTER).bytes(b"store").cap(send_side).call(fabric_ep) {
                    Ok(r) if r.label() == 0 => {}
                    other => dprintln!("init: registering the store failed: {:?}", other.map(|r| r.label())),
                }
            }
            // The services started before the store: run what it has installed for them.
            for name in ["console", "netd", "fabricd"] {
                let rd = archive.find(name).map(|e| e.data);
                if let Some((bytes, "store")) = prism_store::Store(fs_ep).prefer(&alloc::format!("program:{name}"), rd)
                    && let Err(e) = restart_service(name, bytes, "the store's installed version", false)
                {
                    dprintln!("init: {name}: {e}");
                }
            }
        }
        Err(e) => dprintln!("init: no store ({e}); services run from the ramdisk"),
    }
    // Accounts, sessions, policy and the audit trail live in the store.
    // authd seals the cluster secret for passkey key slots (svc::SEAL, its own badge) and
    // keeps the unlock record on the ESP (setup proposal S4).
    let authd_svc = cap::mint(0, svc_ep, 0, Rights::SEND | Rights::GRANT, svc::AUTHD_BADGE).expect("authd svc cap");
    start_service(&archive, "authd", "", &[
        pool.clone(),
        // authd registers a copy with the fabric for other nodes' authd (DERIVE: see above).
        Grant(auth_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(fs_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
        // Badged as the registrant of `auth` (fabric N8): no other holder takes the name.
        Grant(cap::mint(0, fabric_ep, 0, Rights::SEND | Rights::GRANT, fabric::service(fabric::REGISTRANT_AUTH)).expect("authd fabric cap"), slots::ARG2, Rights::SEND | Rights::GRANT),
        Grant(authd_svc, slots::ARG3, Rights::SEND | Rights::GRANT),
        Grant(blk_esp, slots::ARG4, Rights::SEND | Rights::GRANT),
    ]);
    let strict = host::setting("strict").and_then(|v| String::from_utf8(v).ok()).map(|v| alloc::format!("strict={}", v.trim())).unwrap_or_default();
    start_service(&archive, "pkgd", &strict, &[
        pool.clone(),
        Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
        Grant(pkgd_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
        // N14: it fetches from the package repository and nothing else: the node's address
        // for connecting out (netd's BADGE_OUTBOUND), not the substrate network. A badge of its
        // own (netd reads 2..15 as connecting out too): its sockets are its alone.
        Grant(cap::mint(0, net_ep, 0, Rights::SEND | Rights::GRANT, prism_abi::net::BADGE_OUTBOUND + 1).expect("pkgd net cap"), slots::ARG1, Rights::SEND | Rights::GRANT),
        Grant(blk_esp, slots::ARG2, Rights::SEND | Rights::GRANT),
        Grant(svc_ep, slots::ARG3, Rights::SEND | Rights::GRANT),
        // Badged as the registrant of `pkgd` (fabric N8).
        Grant(cap::mint(0, fabric_ep, 0, Rights::SEND | Rights::GRANT, fabric::service(fabric::REGISTRANT_PKGD)).expect("pkgd fabric cap"), slots::ARG4, Rights::SEND | Rights::GRANT),
        // The object store lives on the shared file system.
        Grant(fs_ep, slots::ARG5, Rights::SEND | Rights::GRANT),
        // Installs, updates and removals are for admins.
        Grant(auth_ep, slots::ARG6, Rights::SEND | Rights::GRANT),
        // An install manifest's configuration ([[network]], [[policy]], [[start]]) is applied
        // as the console (minimal-base proposal Section 3): procd and authd badged so.
        Grant(cap::mint(0, procd_ep, 0, Rights::SEND | Rights::GRANT, auth::badge(auth::P_CONSOLE, 0)).expect("pkgd procd cap"), slots::ARG7, Rights::SEND | Rights::GRANT),
        Grant(cap::mint(0, auth_ep, 0, Rights::SEND | Rights::GRANT, auth::badge(auth::P_CONSOLE, 0)).expect("pkgd auth cap"), slots::FIRST_FREE, Rights::SEND | Rights::GRANT),
    ]);
    // The host's install manifest (fw_cfg `opt/prism/install`), or word that there is none:
    // pkgd waits for it before applying one. Sent from a thread: pkgd answers once it has
    // seeded its store, and the boot goes on meanwhile.
    *HOST_INSTALL.lock() = Some((pkgd_ep, fw_cfg_file("opt/prism/install").unwrap_or_default()));
    thread::spawn(host_install_thread, 0).expect("host install thread");
    thread::spawn(power_button_thread, 0).expect("power button thread");
    // N14: gpud reads only system files from the store (its firmware and CUDA kernels,
    // `firmware:` and `cuda:`): its store capability is badged `auth::P_READER`, casd's guest
    // (system files and `public`, no writes), instead of the machine's. The default since it
    // was tried on the GPU (firmware, decoder and detector, 2026-11-28); the host's
    // opt/prism/gpud-store-reader = 0 gives it the machine's store as before
    // (docs/proposals/2026-11-28-service-caps.md).
    let gpud_reader = host::setting("gpud-store-reader").as_deref().map(|t| t.trim_ascii()) != Some(b"0");
    let gpud_store = if gpud_reader { cap::mint(0, fs_ep, 0, Rights::SEND | Rights::GRANT, auth::badge(auth::P_READER, 0)).expect("gpud store cap") } else { fs_ep };
    start_optional(&archive, "gpud", if gpud_reader { "store-reader" } else { "store-machine" }, &[
        pool.clone(), hw[0].clone(), hw[1].clone(),
        Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
        Grant(gpu_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(cap::mint(0, fabric_ep, 0, Rights::SEND | Rights::GRANT, fabric::service(0)).expect("gpud fabric cap"), slots::ARG1, Rights::SEND | Rights::GRANT),
        // Firmware and CUDA kernels come from the store (a package may replace them).
        Grant(gpud_store, slots::ARG2, Rights::SEND | Rights::GRANT),
    ]);
    // Object detection on the GPU for workloads granted `gpu-detect`: the one holder of the
    // GPU among them (its model comes from the store).
    // N14: detectd reads one thing from the store, its model (tagged `detector`): its store
    // capability is badged with a service principal of its own, `detectd`, that reads nodes
    // tagged `detector` (and system files and `public`) and writes and makes nothing
    // (authd: writes `-`). The default since it was tried on the GPU VM (the model loads,
    // detection runs, 2026-11-28); the host's opt/prism/detectd-store-scoped = 0 gives it
    // the machine's store as before (docs/proposals/2026-11-28-service-caps.md).
    let detectd_scoped = host::setting("detectd-store-scoped").as_deref().map(|t| t.trim_ascii()) != Some(b"0");
    if !detectd_scoped {
        dprintln!("init: detectd reads the store as the machine (detectd-store-scoped=0)");
    }
    // The read check against /n14/tagged.txt and /n14/untagged.txt is the test's only
    // (tools/test_service_caps.py: opt/prism/detectd-store-check = 1): never on a machine.
    let detectd_check = fw_cfg_file("opt/prism/detectd-store-check").as_deref().map(|t| t.trim_ascii()) == Some(b"1");
    let detectd_store = if detectd_scoped {
        match ipc::Message::new(auth::SERVICE).bytes(b"detectd\0detector\0-\0").call(auth_ep) {
            Ok(r) if r.label() == 0 && auth::principal_of(r.word(0)) >= auth::P_FIRST => {
                cap::mint(0, fs_ep, 0, Rights::SEND | Rights::GRANT, r.word(0)).ok()
            }
            r => {
                dprintln!("init: no service principal for detectd ({}): it reads the store as the machine", match r { Ok(r) => alloc::format!("label {}", r.label()), Err(e) => alloc::format!("{e:?}") });
                None
            }
        }
    } else {
        None
    };
    let detectd_args = match (detectd_store.is_some(), detectd_check) {
        (true, true) => "store-scoped store-check",
        (true, false) => "store-scoped",
        (false, _) => "store-machine",
    };
    start_optional(&archive, "detectd", detectd_args, &[
        pool.clone(),
        Grant(detect_ep, slots::ARG0, Rights::RECV | Rights::GRANT),
        Grant(detectd_store.unwrap_or(fs_ep), slots::ARG6, Rights::SEND | Rights::GRANT),
        Grant(gpu_ep, slots::ARG7, Rights::SEND | Rights::GRANT),
    ]);
    // Remote shares (SMB2/3) for Linux programs whose manifests mount `share://...`.
    // Legacy `share://server/share` mounts (before declared shares, `share define`): off
    // unless the host's `opt/prism/shares-legacy` is 1 or the build says
    // PRISM_SHARES_LEGACY=1. They name no share record and need no grant or policy, and
    // use the host's credentials for whatever server and share a manifest names. Off:
    // procd refuses them and sharefsd too.
    let legacy = match host::setting("shares-legacy").as_deref().map(|t| t.trim_ascii()) {
        Some(b"0") => false,
        Some(b"1") => true,
        _ => option_env!("PRISM_SHARES_LEGACY") == Some("1"),
    };
    let shares_legacy = if legacy { " shares-legacy=1" } else { " shares-legacy=0" };
    *SHARE.lock() = share_ep;
    // The share service reads disks that are not PrismOS's (a ZFS pool's, mounted as
    // shares). It writes one only if the machine's owner put the pool on the write list:
    // here, the pools named in the machine's setting `zfs-writable` (the hypervisor's
    // `opt/prism/zfs-writable`, or on the metal the host record: pool GUIDs, one per line or
    // comma separated,
    // decimal or 0x hex; a machine without that word has an empty list, and then the
    // share service does not even hold the right to ask).
    let mut listed = 0;
    for guid in host::setting("zfs-writable").unwrap_or_default().split(|b| matches!(*b, b'\n' | b',' | b' ')).filter_map(|l| core::str::from_utf8(l).ok()).map(str::trim).filter(|l| !l.is_empty()) {
        let Some(guid) = guid.strip_prefix("0x").map_or_else(|| guid.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok()) else {
            dprintln!("init: zfs-writable: {guid:?} is not a pool GUID");
            continue;
        };
        for index in 0..64u64 {
            if !matches!(ipc::Message::new(blk::FOREIGN_INFO).word(index).call(blk_ep), Ok(r) if r.label() == 0) {
                break;
            }
            if matches!(ipc::Message::new(blk::FOREIGN_ALLOW).word(index).word(guid).call(blk_ep), Ok(r) if r.label() == 0) {
                listed += 1;
            }
        }
    }
    ZFS_WRITTEN.store(listed > 0, core::sync::atomic::Ordering::Relaxed);
    let foreign_rights: &[u64] = if listed > 0 { &[blk::PART_FOREIGN, blk::PART_FOREIGN_WRITE] } else { &[blk::PART_FOREIGN] };
    let blk_foreign = cap::mint(0, blk_ep, 0, Rights::SEND | Rights::GRANT, blk::badge(foreign_rights)).expect("foreign blk cap");
    start_optional(&archive, "sharefsd", shares_legacy.trim(), &[
        pool.clone(),
        Grant(share_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
        // N14: it connects to SMB servers and nothing else: the node's address for
        // connecting out (netd's BADGE_OUTBOUND), not the substrate network. A badge of its own,
        // as pkgd has.
        Grant(cap::mint(0, net_ep, 0, Rights::SEND | Rights::GRANT, prism_abi::net::BADGE_OUTBOUND + 2).expect("sharefsd net cap"), slots::ARG1, Rights::SEND | Rights::GRANT),
        Grant(blk_foreign, slots::ARG2, Rights::SEND | Rights::GRANT),
    ]);
    // The node-wide linuxd only for the host's fallback (`opt/prism/linux-instance` = 0):
    // otherwise every Linux program has a linuxd instance of its own, started by procd
    // (ADR-018; design note 2026-11-21-linuxd-instances-default).
    let linux_fallback = host::setting("linux-instance").as_deref().map(|t| t.trim_ascii()) == Some(b"0");
    LINUX_FALLBACK.store(linux_fallback, core::sync::atomic::Ordering::Relaxed);
    if linux_fallback {
    start_optional(&archive, "linuxd", "", &[
        pool.clone(),
        Grant(linux_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT),
        Grant(net_ep, slots::ARG1, Rights::SEND | Rights::GRANT),
        // No store, fabric or sharefsd capability: procd gives it each owner's, badged and
        // without DERIVE, before it starts that owner's program (`linux::OWNER`). It cannot
        // act as anyone procd did not name.
    ]);
    } else {
        dprintln!("init: no node-wide linuxd: every Linux program runs in a linuxd instance of its own");
    }
    // The per-program linuxd (ADR-018) for every Linux program: the host's
    // `opt/prism/linux-instance`. Until S4.4 they run under the node-wide linuxd by default.
    // `0` there: never an instance, not even for a manifest that asks for one (the fallback
    // to the node-wide linuxd, ADR-018 step 3).
    let mut procd_args = String::from(if linux_fallback { "linux-instance=0" } else { "linux-instance" });
    procd_args.push_str(shares_legacy);
    // N12: a Linux program gets the outbound network and the store only when its manifest
    // declares them (`net`; a store mount, a root file system in the store, `store`): the
    // default since the repository's manifests say what they use. The host's fw_cfg
    // `opt/prism/linux-declared` = 0 is the fallback: every Linux program has both, as
    // before (docs/proposals/2026-11-28-linux-declared-access.md).
    if host::setting("linux-declared").as_deref().map(|t| t.trim_ascii()) == Some(b"0") {
        dprintln!("init: Linux programs get the network and the store whether declared or not (linux-declared=0)");
    } else {
        procd_args.push_str(" linux-declared=1");
    }
    start_service(&archive, "procd", &procd_args, &[
        pool.clone(),
        Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
        // procd publishes a SEND copy of its own endpoint, so it needs SEND too. DERIVE on
        // what it hands to programs: every copy is minted with its owner's badge.
        Grant(procd_ep, slots::ARG0, Rights::RECV | Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(fabric_ep, slots::ARG1, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(console_ep, slots::ARG2, Rights::SEND | Rights::GRANT),
        Grant(pkgd_ep, slots::ARG3, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(net_ep, slots::ARG4, Rights::SEND | Rights::GRANT),
        Grant(svc_ep, slots::ARG5, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(linux_ep, slots::ARG6, Rights::SEND | Rights::GRANT),
        Grant(fs_ep, slots::ARG7, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        // The ARG slots are full: the GPU service sits at the first free slot, authd next.
        // DERIVE: procd mints GPU buffer permits (gpu::buffer::permit, badged with the
        // program) for linuxd and `gpu-buffer` components; programs never get it.
        Grant(gpu_ep, slots::FIRST_FREE, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        Grant(auth_ep, slots::FIRST_FREE + 1, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        // DERIVE: procd mints a copy badged with its principal for a native component
        // granted `gpu-detect` (the recorder), so detectd knows whose pictures it leaves.
        Grant(detect_ep, slots::FIRST_FREE + 2, Rights::SEND | Rights::GRANT | Rights::DERIVE),
        // For the linuxd instance of a Linux program that mounts a share (ADR-018).
        // procd mints a copy badged with each program's principal (never the bare endpoint).
        Grant(share_ep, slots::FIRST_FREE + 3, Rights::SEND | Rights::GRANT | Rights::DERIVE),
    ]);
    // Test only (tools/test_devmem_scope.py, review 3 H4): the host's
    // opt/prism/devmem-probe = 1 starts `hello --devmem-probe` with a driver's hardware
    // capabilities, to ask the kernel for device memory that is no device's. After the drivers
    // started: PCI configuration space (0xCF8/0xCFC) is one address register for everyone.
    if fw_cfg_file("opt/prism/devmem-probe").as_deref().map(|t| t.trim_ascii()) == Some(b"1") {
        let console = cap::copy(0, console_ep, 0, Rights::SEND).expect("probe console cap");
        // Not supervised: it says what it got and ends.
        let started = archive.find("hello").ok_or_else(|| String::from("hello: not in the ramdisk")).and_then(|e| {
            spawn(e.data, "devmem-probe", "--devmem-probe", &info.framebuffer, &[
                pool.clone(), hw[0].clone(), hw[1].clone(),
                Grant(slots::RAMDISK, slots::RAMDISK, Rights::READ | Rights::MAP),
                Grant(console, slots::ARG0, Rights::SEND),
            ])
        });
        if let Err(e) = started {
            dprintln!("init: devmem-probe: {e}");
        }
    }
    // The web interface is not started here: it is a workload (webd.manifest.toml:
    // `singleton`, `autostart`), one instance for the machine, placed by procd's leader.
    // The shell is the console: whatever it asks for (and every program typed there) is
    // asked as `console`, until someone logs in with `login`.
    let as_console = |ep: CapSlot| cap::mint(0, ep, 0, Rights::SEND | Rights::GRANT, auth::badge(auth::P_CONSOLE, 0)).expect("console cap");
    // (N14: the shell sends nothing to the network, the fabric or pkgd itself: the programs
    // typed there get theirs from procd. It holds only its console, procd and authd.)
    let sh_auth = as_console(auth_ep);
    // procd knows the shell by its own badge: it may run programs as whoever logs in there.
    let sh_procd = cap::mint(0, procd_ep, 0, Rights::SEND | Rights::GRANT, auth::SHELL).expect("shell procd cap");
    start_service(&archive, "shell", "", &[
        pool.clone(),
        Grant(console_ep, slots::ARG0, Rights::SEND | Rights::GRANT),
        Grant(sh_procd, slots::ARG3, Rights::SEND | Rights::GRANT),
        Grant(sh_auth, slots::ARG5, Rights::SEND | Rights::GRANT),
    ]);

    serve(svc_ep);
}

/// A service's binary: the store's installed version once the store is up, else the
/// ramdisk's.
fn service_bytes(archive: &prism_tar::Archive, name: &str) -> Option<(Vec<u8>, &'static str)> {
    let rd = archive.find(name).map(|e| e.data);
    let store = SUP.lock().as_ref().unwrap().store;
    match store {
        Some(ep) => prism_store::Store(ep).prefer(&alloc::format!("program:{name}"), rd),
        None => rd.map(|d| (d.to_vec(), "ramdisk")),
    }
}

/// Load a core service and record it for supervision. A core service missing from both
/// the store and the ramdisk is a broken image: init stops there.
fn start_service(archive: &prism_tar::Archive, name: &str, args: &str, grants: &[Grant]) {
    let (bytes, from) = service_bytes(archive, name).unwrap_or_else(|| panic!("init: {name} neither in the store nor in the ramdisk"));
    launch_service(name, args, grants, bytes, from).unwrap_or_else(|e| panic!("init: {e}"));
}

/// Start an optional service ([`OPTIONAL`]) if its package is installed; else keep it
/// pending for `svc start`.
fn start_optional(archive: &prism_tar::Archive, name: &str, args: &str, grants: &[Grant]) {
    debug_assert!(OPTIONAL.contains(&name));
    let started = match service_bytes(archive, name) {
        Some((bytes, from)) => launch_service(name, args, grants, bytes, from),
        None => Err(alloc::format!("{name}: not installed")),
    };
    if let Err(e) = started {
        dprintln!("init: {e} (optional; `svc start {name}` once its package is installed)");
        SUP.lock().as_mut().unwrap().pending.push(Pending { name: String::from(name), args: String::from(args), grants: grants.to_vec() });
    }
}

/// `svc start <name>`: an optional service whose package was installed after boot.
fn start_pending(name: &str) -> Result<String, String> {
    if !OPTIONAL.contains(&name) {
        return Err(alloc::format!("{name}: not an optional service (those are {})", OPTIONAL.join(", ")));
    }
    if name == "linuxd" && !LINUX_FALLBACK.load(core::sync::atomic::Ordering::Relaxed) {
        // Nothing node-wide runs Linux programs: procd starts a linuxd instance for each
        // from the installed binary (ADR-018). Installed is all it takes.
        let ramdisk = SUP.lock().as_ref().unwrap().ramdisk;
        return if service_bytes(&prism_tar::Archive::new(ramdisk), name).is_some() {
            Ok(String::from("linuxd: every Linux program starts in a linuxd instance of its own; nothing node-wide to start"))
        } else {
            Err(String::from("linuxd: not installed (pkg install it first)"))
        };
    }
    let (args, grants, ramdisk) = {
        let g = SUP.lock();
        let s = g.as_ref().unwrap();
        if s.services.iter().any(|x| x.name == name) {
            return Ok(alloc::format!("{name} is already running"));
        }
        let p = s.pending.iter().find(|p| p.name == name).ok_or_else(|| alloc::format!("{name}: not pending"))?;
        (p.args.clone(), p.grants.clone(), s.ramdisk)
    };
    let (bytes, from) = service_bytes(&prism_tar::Archive::new(ramdisk), name).ok_or_else(|| alloc::format!("{name}: not installed (pkg install it first)"))?;
    launch_service(name, &args, &grants, bytes, from)?;
    SUP.lock().as_mut().unwrap().pending.retain(|p| p.name != name);
    Ok(alloc::format!("{name} started from the {from}"))
}

fn launch_service(name: &str, args: &str, grants: &[Grant], bytes: Vec<u8>, from: &str) -> Result<(), String> {
    let fb = SUP.lock().as_ref().unwrap().framebuffer;
    let process = spawn(&bytes, name, args, &fb, grants).map_err(|e| alloc::format!("{name}: {e}"))?;
    let exit_ntf = SUP.lock().as_ref().unwrap().exit_ntf;
    let _ = thread::process_set_exit_notification(process, exit_ntf, BIT_EXIT);
    dprintln!("init: {name} started from the {from} (process cap {process})");
    SUP.lock().as_mut().unwrap().services.push(Service {
        name: String::from(name),
        args: String::from(args),
        process,
        grants: grants.to_vec(),
        current: bytes,
        previous: None,
        trial_until: 0,
        generation: 1,
        state: "running",
    });
    if name == "sharefsd" {
        send_share_credentials(*SHARE.lock());
        send_zfs_takeover(*SHARE.lock());
    }
    Ok(())
}

/// Hands pkgd the host's install manifest (`pkg::HOST_INSTALL`), in a frame: it may be
/// larger than one message.
extern "C" fn host_install_thread(_: u64) -> ! {
    if let Some((pkgd, text)) = HOST_INSTALL.lock().take() {
        let mut frame = None;
        if !text.is_empty() {
            let pages = (text.len() as u64).div_ceil(4096);
            match mem::alloc_mapped(pages) {
                Ok((f, va)) => {
                    // SAFETY: pages writable pages mapped at va.
                    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), va as *mut u8, text.len()) };
                    let _ = mem::unmap_from(0, va, pages);
                    frame = Some(f);
                }
                Err(e) => dprintln!("init: install manifest from the host not passed on: {e:?}"),
            }
            if frame.is_some() {
                dprintln!("init: install manifest from the host ({} bytes)", text.len());
            }
        }
        // Built last: the IPC buffer is this thread's, and nothing may run between.
        let m = match frame {
            Some(f) => ipc::Message::new(prism_abi::pkg::HOST_INSTALL).word(text.len() as u64).cap(f),
            None => ipc::Message::new(prism_abi::pkg::HOST_INSTALL).word(0),
        };
        let _ = m.call(pkgd);
        if let Some(f) = frame {
            let _ = cap::delete(f);
        }
    }
    prism_rt::sys::thread_exit()
}

/// A hypervisor's word that a ZFS pool may be taken from a host that left it in use (QEMU
/// `-fw_cfg name=opt/prism/zfs-takeover`, for the test machines): `<guid>@<host>/<txg>`,
/// the pool with the host name in its labels and its newest transaction group as whoever
/// wrote the word saw them. It is told to the share service at this start, which keeps it
/// in memory for the pool's next mount and takes the pool only if it is still so and
/// nobody writes it (docs/proposals/2026-12-22-zfs-takeover.md). The same word in the
/// host record on the boot partition is not taken (`host::weakens`): a file there does
/// not vouch that a host is gone. On a machine an admin says it in the web interface.
fn send_zfs_takeover(share_ep: CapSlot) {
    let Some(text) = host::setting("zfs-takeover") else { return };
    for word in text.split(|b| matches!(*b, b'\n' | b',' | b' ')).filter_map(|l| core::str::from_utf8(l).ok()).map(str::trim).filter(|l| !l.is_empty()) {
        let number = |t: &str| t.strip_prefix("0x").map_or_else(|| t.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok());
        let parsed = word.split_once('@').and_then(|(guid, rest)| {
            let (host, txg) = rest.rsplit_once('/')?;
            Some((number(guid)?, host, number(txg)?)).filter(|(_, host, _)| !host.is_empty())
        });
        let Some((guid, seen_host, txg)) = parsed else {
            dprintln!("init: zfs-takeover: {word:?} is not <pool guid>@<host name in its labels>/<its newest transaction group>: not used");
            continue;
        };
        match ipc::Message::new(prism_abi::share::TAKEOVER).word(guid).word(txg).word(prism_abi::share::TAKEOVER_AT_MOUNT).bytes(seen_host.as_bytes()).call(share_ep) {
            Ok(r) if r.label() == 0 => dprintln!("init: zfs-takeover: on the hypervisor's word, pool {guid:#x} may be taken from host {seen_host:?} at its next mount, once, if it is still at transaction group {txg} and nobody writes it"),
            _ => dprintln!("init: zfs-takeover: the share service did not take the word for pool {guid:#x}"),
        }
    }
}

/// An admin's word, from the web interface, that the host which left a ZFS pool in use is
/// gone (`svc::ZFS_TAKEOVER`): passed to the share service, which takes the pool at once
/// or says why not. `who` is the badge of the capability the request came by; that it may
/// `admin` was asked of authd before this (and noted there). What the labels said and
/// what came of it goes to the audit trail here. (ok, a sentence).
fn zfs_takeover(who: u64, guid: u64, txg: u64, seen_host: &str) -> (bool, String) {
    let share_ep = *SHARE.lock();
    let printable = !seen_host.is_empty() && seen_host.len() <= 255 && seen_host.bytes().all(|b| (0x21..0x7F).contains(&b));
    let (ok, said) = if !printable {
        (false, String::from("the host name in a pool's labels is one printable word"))
    } else if share_ep == 0 {
        (false, String::from("the share service is not running"))
    } else {
        match ipc::Message::new(prism_abi::share::TAKEOVER).word(guid).word(txg).word(prism_abi::share::TAKEOVER_NOW).bytes(seen_host.as_bytes()).call(share_ep) {
            Ok(r) => {
                let mut b = [0u8; 600];
                let n = r.bytes_at(0, &mut b);
                (r.label() == 0, String::from_utf8_lossy(&b[..n]).into_owned())
            }
            Err(e) => (false, alloc::format!("the share service did not answer: {e:?}")),
        }
    };
    dprintln!("init: zfs takeover of pool {guid:#x} (seen: host {seen_host:?}, transaction group {txg}): {said}");
    let host: String = seen_host.chars().filter(|c| c.is_ascii_graphic()).take(64).collect();
    prism_rt::auth::note(*AUTHD.lock(), who, ok, "admin", &alloc::format!("zfs takeover pool {guid:#x} host {host} txg {txg}: {}", if ok { "taken over" } else { "refused" }));
    (ok, said)
}

/// Share credentials from the host (QEMU `-fw_cfg name=opt/prism/share-credentials`), or
/// from the host record on a machine that has no host to give them, one
/// `server/share user password` per line: manifests then mount `share://server/share`
/// without a password in them. sharefsd takes them once; nothing else can read them back.
fn send_share_credentials(share_ep: CapSlot) {
    // The host's, or on a machine without one the console's, kept in the host record
    // under the cluster secret (credentials.rs).
    let from_host = fw_cfg_file("opt/prism/share-credentials").filter(|t| !t.trim_ascii().is_empty());
    let source = if from_host.is_some() { "the host" } else { "the host record" };
    let text = from_host.or_else(|| {
        let secret = SUP.lock().as_ref().and_then(|s| s.casd.as_ref().map(|c| c.1.clone())).unwrap_or_default();
        credentials::load(&secret).map(String::into_bytes)
    });
    if let Some(text) = text {
        let lines = text.split(|&b| b == b'\n').filter(|l| !l.trim_ascii().is_empty()).count();
        match ipc::Message::new(prism_abi::share::CREDENTIALS).bytes(text.trim_ascii_end()).call(share_ep) {
            Ok(r) if r.label() == 0 => dprintln!("init: share credentials from {source} ({lines} entries)"),
            _ => dprintln!("init: sharefsd refused the share credentials"),
        }
    }
}

/// The tag of the machine's own node that says "a person unlocks this machine" (review 4,
/// M5). Inside the encrypted store: it is read only once the store is open, and nobody
/// with the boot partition alone can remove it.
const UNLOCK_PERSON: &str = "unlock-person";

/// The machine's nodes with that tag (a person's node of that name says nothing).
fn unlock_person_nodes(s: &prism_store::Store) -> Option<Vec<u64>> {
    Some(s.find(UNLOCK_PERSON).ok()?.into_iter().filter(|&id| s.stat(id).is_ok_and(|st| st.owner_name == "system")).collect())
}

/// The tag of the machine's own node that says "this machine sealed its secret to a
/// measured kernel" (review 4, M5 C). From then on a start that is not measured gets no
/// slot: see `tpm::keep`. Inside the store for the reason `unlock-person` is.
const UNLOCK_MEASURED: &str = "unlock-measured";

fn unlock_measured_nodes(s: &prism_store::Store) -> Vec<u64> {
    s.find(UNLOCK_MEASURED).map(|ids| ids.into_iter().filter(|&id| s.stat(id).is_ok_and(|st| st.owner_name == "system")).collect()).unwrap_or_default()
}

fn unlock_measured(fs_ep: CapSlot) -> bool {
    !unlock_measured_nodes(&prism_store::Store(fs_ep)).is_empty()
}

/// Does a person unlock this machine? What the host record says (`record`), and what the
/// store remembers: `unlock = person` once set stays, whatever became of the record's
/// line, until `svc host set unlock tpm` at the console of the unlocked machine. With the
/// store closed there is only the record.
fn unlock_by_person(fs_ep: CapSlot, record: bool, tpm_gave: bool) -> bool {
    let s = prism_store::Store(fs_ep);
    let Some(kept) = unlock_person_nodes(&s) else { return record };
    if record {
        if kept.is_empty() && s.create(&[UNLOCK_PERSON], None, false).is_ok() {
            dprintln!("init: unlock = person is remembered in the store");
        }
        return true;
    }
    if kept.is_empty() {
        return false;
    }
    dprintln!("init: this machine was set to be unlocked by a person, and the host record no longer says so: it still is (the line is put back; `svc host set unlock tpm` changes it)");
    if tpm_gave {
        dprintln!("init: WARNING: and the TPM unlocked it at this start, from a slot that had been removed: somebody put an older host record back. The slot is removed again");
    }
    if let Err(e) = host::set_internal("unlock", Some("person")) {
        dprintln!("init: the line could not be put back ({e})");
    }
    true
}

/// `svc host set unlock <value>` on the running machine: the store's memory of it follows
/// (see [`unlock_by_person`]). What it did, for the console.
pub fn remember_unlock(value: &str) -> String {
    let Some(ep) = SUP.lock().as_ref().and_then(|s| s.store) else { return String::new() };
    let s = prism_store::Store(ep);
    // `tpm-unmeasured`: the owner goes back to a slot that names no kernel, on purpose.
    let mut more = String::new();
    if value == "tpm-unmeasured" {
        let noted = unlock_measured_nodes(&s);
        if !noted.is_empty() {
            for id in noted {
                let _ = s.delete(id);
            }
            more.push_str("; the store no longer says that this machine seals only to a measured kernel");
        }
    }
    let person = value == "person";
    let Some(kept) = unlock_person_nodes(&s) else { return more };
    more + match (person, kept.is_empty()) {
        (true, true) => match s.create(&[UNLOCK_PERSON], None, false) {
            Ok(_) => "; remembered in the store: removing this line later does not undo it",
            Err(_) => "; the store did not take the note of it",
        },
        (false, false) => {
            for id in kept {
                let _ = s.delete(id);
            }
            "; the store no longer says that a person unlocks"
        }
        _ => "",
    }
}

/// Replace a running service with `bytes`. The old binary is kept for rollback until the
/// trial window passes; `trial` false means this is itself a rollback or crash restart.
fn restart_service(name: &str, bytes: Vec<u8>, reason: &str, trial: bool) -> Result<String, String> {
    let (old_process, grants, mut args, fb, exit_ntf, next_generation) = {
        let g = SUP.lock();
        let s = g.as_ref().unwrap();
        let svc = s.services.iter().find(|x| x.name == name).ok_or_else(|| alloc::format!("{name}: not a supervised service"))?;
        (svc.process, svc.grants.clone(), svc.args.clone(), s.framebuffer, s.exit_ntf, svc.generation + 1)
    };
    // A new netd hands out interface ids its predecessors never did (the workloads'
    // capabilities carry theirs): it is told which instance it is.
    if name == "netd" {
        args = alloc::format!("{args} generation={next_generation}").trim().into();
    }
    let process = spawn(&bytes, name, &args, &fb, &grants)?;
    let _ = thread::process_set_exit_notification(process, exit_ntf, BIT_EXIT);
    let _ = thread::process_destroy(old_process);
    let _ = cap::delete(old_process);
    let mut g = SUP.lock();
    let s = g.as_mut().unwrap();
    let svc = s.services.iter_mut().find(|x| x.name == name).unwrap();
    let old = core::mem::replace(&mut svc.current, bytes);
    svc.process = process;
    svc.generation += 1;
    let generation = svc.generation;
    if trial {
        svc.previous = Some(old);
        svc.trial_until = sys::uptime_ms() + ROLLBACK_MS;
        svc.state = "trial";
        let _ = ipc::timer_set(exit_ntf, ROLLBACK_MS + 100, BIT_TIMER);
    } else {
        svc.previous = None;
        svc.state = "running";
    }
    dprintln!("init: {name} restarted ({reason}), generation {generation}{}", if trial { ", on trial" } else { "" });
    // A new casd waits for the pool secret before it serves; a new fabricd stays silent
    // until it has the cluster key.
    let (casd, fabric, netd, procd) = (s.casd.clone(), s.fabric.clone(), s.net.clone(), s.procd);
    drop(g);
    if name == "casd"
        && let Some((ep, key)) = casd
        && let Err(e) = prism_store::Store(ep).unlock(&key)
    {
        dprintln!("init: casd stays locked ({e})");
    }
    if name == "fabricd"
        && let Some((ep, key)) = fabric
    {
        send_fabric_key(ep, &key);
    }
    if name == "netd"
        && let Some((ep, key)) = netd
    {
        send_net_key(ep, &key);
    }
    // The workloads' interfaces, under the ids their capabilities carry (procd keeps what
    // it asked of netd): their networks come back without the workloads restarting.
    if name == "netd"
        && let Some(ep) = procd
    {
        match ipc::Message::new(prism_abi::procd::NET_RESTARTED).call(ep) {
            Ok(r) if r.label() == 0 => dprintln!("init: procd restored {} workload interface(s) on the new netd ({} refused)", r.word(0), r.word(1)),
            other => dprintln!("init: procd did not restore the workload interfaces: {:?}", other.map(|r| r.label())),
        }
    }
    Ok(alloc::format!("{name} restarted, generation {generation}{}", if trial { alloc::format!(", on trial for {ROLLBACK_MS} ms") } else { String::new() }))
}

/// Watches exits: a service that dies on trial is rolled back; one that dies later is
/// restarted with the same binary. Timers promote trials to "running".
extern "C" fn watch_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    loop {
        let bits = ipc::wait(ntf).unwrap_or(0);
        let now = sys::uptime_ms();
        let mut actions: Vec<(String, Vec<u8>, &'static str)> = Vec::new();
        {
            let mut g = SUP.lock();
            let s = g.as_mut().unwrap();
            for svc in s.services.iter_mut() {
                let dead = thread::process_info(svc.process).map(|(t, _)| t == 0).unwrap_or(true);
                if dead && svc.state != "dead" {
                    if svc.state == "trial" && svc.previous.is_some() {
                        let prev = svc.previous.take().unwrap();
                        svc.state = "dead";
                        actions.push((svc.name.clone(), prev, "rolled back: new version died on trial"));
                    } else {
                        svc.state = "dead";
                        actions.push((svc.name.clone(), svc.current.clone(), "restarted after a crash"));
                    }
                } else if svc.state == "trial" && bits & BIT_TIMER != 0 && now >= svc.trial_until {
                    svc.state = "running";
                    svc.previous = None;
                    dprintln!("init: {} generation {} promoted", svc.name, svc.generation);
                }
            }
        }
        let store = SUP.lock().as_ref().unwrap().store;
        for (name, bytes, why) in actions {
            if let Err(e) = restart_service(&name, bytes, why, false) {
                dprintln!("init: {name}: {why} failed: {e}");
                continue;
            }
            // The store's `installed` goes back too, so the next boot runs the old version.
            if why.starts_with("rolled back")
                && let Some(ep) = store
            {
                match prism_store::Store(ep).rollback(&alloc::format!("program:{name}")) {
                    Ok(Some(n)) => dprintln!("init: {name}: node #{n} installed again in the store"),
                    Ok(None) => {}
                    Err(e) => dprintln!("init: {name}: store rollback: {e}"),
                }
            }
        }
    }
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; 256];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let caller = msg.badge();
        // The request's label and START's name (HOST's text) are read before anything else: asking authd
        // below reuses this thread's IPC buffer, which holds the request.
        let label = msg.label();
        // (ZFS_TAKEOVER's words and host name likewise.)
        let (word0, word1) = (msg.word(0), msg.word(1));
        let start_name = if label == svc::ZFS_TAKEOVER {
            let n = msg.bytes_at(2, &mut scratch);
            String::from(core::str::from_utf8(&scratch[..n]).unwrap_or("").trim())
        } else if label == svc::START || label == svc::HOST {
            let n = msg.bytes_at(0, &mut scratch);
            String::from(core::str::from_utf8(&scratch[..n]).unwrap_or("").trim())
        } else {
            String::new()
        };
        let sealing = msg.label() == svc::SEAL && caller == svc::AUTHD_BADGE;
        let setup = msg.label() == svc::SETUP && caller == svc::SETUP_BADGE;
        if msg.label() != svc::LIST && caller != 0 && !sealing && !setup {
            // Only the services restart services (pkgd's updates); a person reboots a node
            // only as an admin.
            let ok = match label {
                // The console's, not an admin's (minimal-base proposal Section 4).
                svc::REBOOT => prism_rt::auth::require(*AUTHD.lock(), caller, "configure", "svc reboot").is_ok(),
                svc::POWEROFF => prism_rt::auth::require(*AUTHD.lock(), caller, "configure", "svc poweroff").is_ok(),
                svc::HOST => prism_rt::auth::require(*AUTHD.lock(), caller, "configure", "svc host").is_ok(),
                svc::START => prism_rt::auth::require(*AUTHD.lock(), caller, "configure", "svc start").is_ok(),
                // An admin's, from the web interface: who is the capability's badge.
                svc::ZFS_POOLS => prism_rt::auth::require(*AUTHD.lock(), caller, "admin", "zfs pools").is_ok(),
                svc::ZFS_TAKEOVER => prism_rt::auth::require(*AUTHD.lock(), caller, "admin", &alloc::format!("zfs takeover pool {word0:#x}")).is_ok(),
                _ => false,
            };
            if !ok && matches!(label, svc::ZFS_POOLS | svc::ZFS_TAKEOVER) {
                msg = ipc::Message::new(1).bytes(b"not allowed: a ZFS pool is listed and taken over by an admin").reply_recv(ep).expect("reply_recv");
                continue;
            }
            if !ok {
                msg = ipc::Message::new(1).bytes(b"not allowed: system config can only be changed at the console").reply_recv(ep).expect("reply_recv");
                continue;
            }
        }
        let reply = match label {
            svc::SETUP if setup => {
                let n = msg.bytes_at(0, &mut scratch);
                let command = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let result = match command {
                    "state" => Ok(live_state()),
                    "install" if LIVE.load(core::sync::atomic::Ordering::Relaxed) => (|| -> Result<String, String> {
                        let store = SUP.lock().as_ref().unwrap().store.ok_or("store not ready")?;
                        let r = ipc::Message::new(store::DURABLE).call(store).map_err(|_| "cannot sync setup configuration")?;
                        if r.label() != 0 { return Err("cannot sync setup configuration".into()); }
                        let r = ipc::Message::new(blk::INSTALL).call(*BLOCK.lock()).map_err(|_| "installer unavailable")?;
                        if r.label() != 0 {
                            let mut b = [0;256]; let n = r.bytes_at(0, &mut b);
                            return Err(String::from_utf8_lossy(&b[..n]).into_owned());
                        }
                        LIVE.store(false, core::sync::atomic::Ordering::Relaxed);
                        Ok("installed: OS and setup configuration saved; remove the ISO before rebooting".into())
                    })(),
                    _ => Err("no pending live installation".into()),
                };
                match result { Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()), Err(e) => ipc::Message::new(1).bytes(e.as_bytes()) }
            }
            svc::RESTART => {
                let n = msg.bytes_at(1, &mut scratch);
                let name = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or("").trim());
                let len = msg.word(0) as usize;
                match msg.caps().first() {
                    Some(&frame) => {
                        let pages = (len as u64).div_ceil(4096).max(1);
                        let result = mem::map_frame(frame, pages, Rights::READ).map_err(|e| alloc::format!("{e:?}")).and_then(|va| {
                            // SAFETY: pages read-only pages mapped at va holding len bytes.
                            let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
                            let _ = mem::unmap_from(0, va, pages);
                            restart_service(&name, bytes, "package update", true)
                        });
                        let _ = cap::delete(frame);
                        match result {
                            Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                            Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                        }
                    }
                    None => ipc::Message::new(1).bytes(b"no binary"),
                }
            }
            svc::START => {
                match start_pending(&start_name) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            svc::LIST => {
                let g = SUP.lock();
                let mut t = String::new();
                for s in &g.as_ref().unwrap().services {
                    t.push_str(&alloc::format!("{} {} {}\n", s.name, s.state, s.generation));
                }
                ipc::Message::new(0).bytes(t.as_bytes())
            }
            svc::SEAL if sealing => {
                let mut key = [0u8; 32];
                let secret = SUP.lock().as_ref().unwrap().casd.as_ref().map(|c| c.1.clone()).unwrap_or_default();
                if msg.bytes_at(0, &mut key) != 32 {
                    ipc::Message::new(1).bytes(b"expected a 32-byte key")
                } else if secret.is_empty() {
                    ipc::Message::new(1).bytes(b"this node has no cluster secret (an unencrypted pool)")
                } else {
                    ipc::Message::new(0).bytes(&seal(&key, &secret))
                }
            }
            svc::REBOOT => {
                dprintln!("init: rebooting");
                wind_down();
                last_words();
                // 0: a restart (1 would turn it off, 2 only read the power button; the word
                // was left unset, so whatever was in the register chose: review 3, L1).
                let _ = prism_rt::sys::syscall2(prism_abi::Syscall::Reboot, slots::POWER as u64, 0);
                ipc::Message::new(1).bytes(b"reboot failed")
            }
            // A service replaced the kernel on the boot partition (pkgd, a kernel package):
            // a machine whose TPM slot names the kernel seals ahead for the new one.
            svc::BOOT_CHANGED if caller == 0 => {
                let secret = SUP.lock().as_ref().unwrap().casd.as_ref().map(|c| c.1.clone()).unwrap_or_default();
                let said = tpm::seal_ahead(&secret);
                dprintln!("init: the kernel on the boot partition changed: {said}");
                ipc::Message::new(0).bytes(said.as_bytes())
            }
            svc::ZFS_TAKEOVER => {
                let (ok, said) = zfs_takeover(caller, word0, word1, &start_name);
                ipc::Message::new(if ok { 0 } else { 1 }).bytes(said.as_bytes())
            }
            svc::ZFS_POOLS => {
                let share_ep = *SHARE.lock();
                let mut b = [0u8; prism_abi::IPC_DATA_BYTES];
                match ipc::Message::new(prism_abi::share::POOLS).call(share_ep) {
                    Ok(r) if share_ep != 0 && r.label() == 0 => {
                        let n = r.bytes_at(0, &mut b);
                        ipc::Message::new(0).bytes(&b[..n])
                    }
                    _ => ipc::Message::new(1).bytes(b"the share service did not list the pools"),
                }
            }
            svc::HOST => {
                match host::request(&start_name) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            svc::POWEROFF => {
                dprintln!("init: turning this node off");
                power_off();
                ipc::Message::new(1).bytes(b"this machine cannot be turned off from here (no ACPI S5)")
            }
            other => {
                dprintln!("init: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}

/// Where a node without its secret stands (setup mode).
#[derive(Clone, Copy, PartialEq)]
enum State {
    /// Blank store partitions: create a cluster or join one.
    Blank,
    /// An encrypted pool: unlock it with the cluster's key.
    Locked,
    /// No PrismOS partitions (live media): install on the disk first.
    NoDisk,
}

impl State {
    fn text(self, blk_ep: CapSlot) -> String {
        match self {
            State::Blank if LIVE.load(core::sync::atomic::Ordering::Relaxed) => live_state(),
            State::Blank => String::from("blank"),
            State::Locked => String::from("locked"),
            State::NoDisk => alloc::format!("nodisk {}", install::disk_sectors(blk_ep)),
        }
    }
}

fn live_state() -> String {
    if !LIVE.load(core::sync::atomic::Ordering::Relaxed) { return "ready".into(); }
    let sectors = ipc::Message::new(blk::INFO).call(*BLOCK.lock()).map(|r| r.word(4)).unwrap_or(0);
    alloc::format!("live {sectors}")
}

/// Serves `svc::SETUP` from setup mode's webd until casd has the secret (a new cluster's,
/// a joined one's, the key of a locked pool), and returns it. Everything else waits for
/// the boot to go on.
fn setup_mode(ep: CapSlot, fs_ep: CapSlot, blk_ep: CapSlot, archive: &prism_tar::Archive, ramdisk: &[u8], mut state: State) -> Vec<u8> {
    let mut scratch = [0u8; 256];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let mut done = None;
        let reply = if msg.label() != svc::SETUP || msg.badge() != svc::SETUP_BADGE {
            ipc::Message::new(1).bytes(b"the node is in setup mode")
        } else {
            let n = msg.bytes_at(0, &mut scratch);
            let line = String::from(core::str::from_utf8(&scratch[..n]).unwrap_or("").trim());
            let (verb, arg) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let arg = arg.trim().as_bytes().to_vec();
            let r = match (verb, state) {
                ("state", _) => Ok(state.text(blk_ep)),
                // Why the TPM did not unlock this machine by itself, if it was asked.
                ("why", _) => Ok(tpm::reason().unwrap_or_default()),
                ("create" | "join", State::Blank) | ("unlock", State::Locked) if arg.len() < 16 => Err(String::from("the key is too short")),
                ("create" | "join", State::Blank) | ("unlock", State::Locked) => match prism_store::Store(fs_ep).unlock(&arg) {
                    Ok(()) => {
                        dprintln!(
                            "init: {}; the boot goes on",
                            match verb {
                                "create" => "a new cluster's secret",
                                "join" => "the cluster's secret (joining)",
                                _ => "the pool is unlocked",
                            }
                        );
                        done = Some(arg);
                        Ok(String::from("ok\n"))
                    }
                    Err(e) if e.errno == LOCKED => Err(String::from("that is not this pool's key")),
                    Err(e) => Err(e.msg),
                },
                ("install", State::NoDisk) => install::install(blk_ep, archive, ramdisk).and_then(|t| {
                    dprintln!("init: {}", t.trim());
                    // casd looks again: the new partitions are blank.
                    match prism_store::Store(fs_ep).unlock(&[]) {
                        Err(e) if e.errno == store::EBLANK => {
                            state = State::Blank;
                            Ok(t)
                        }
                        Err(e) => Err(alloc::format!("{t}but the store does not see them: {e}")),
                        Ok(()) => Err(String::from("the store opened without a secret")),
                    }
                }),
                (_, _) => Err(alloc::format!("not now: the node is {}", state.text(blk_ep))),
            };
            match r {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            }
        };
        if let Some(secret) = done {
            let _ = reply.reply();
            return secret;
        }
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}

/// The cluster secret sealed for a key slot (prism_abi::unlock): ChaCha20-Poly1305 under
/// `key` with a zero nonce (each key seals this one message), the tag after it.
fn seal(key: &[u8; 32], secret: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let mut out = secret.to_vec();
    let tag = ChaCha20Poly1305::new(key.into()).encrypt_in_place_detached(Nonce::from_slice(&[0; 12]), b"", &mut out).expect("seal");
    out.extend_from_slice(&tag);
    out
}

/// Gives fabricd the cluster secret (empty: none, traffic in the clear).
fn send_fabric_key(ep: CapSlot, key: &[u8]) {
    match ipc::Message::new(fabric::SET_KEY).bytes(key).call(ep) {
        Ok(r) if r.label() == 0 => {}
        other => dprintln!("init: fabricd refused the cluster key: {:?}", other.map(|r| r.label())),
    }
}

/// Gives netd the cluster secret for the internal network's tunnel (empty: frames stay on
/// their node).
fn send_net_key(ep: CapSlot, key: &[u8]) {
    match ipc::Message::new(prism_abi::net::SET_KEY).bytes(key).call(ep) {
        Ok(r) if r.label() == 0 => {}
        other => dprintln!("init: netd refused the cluster key: {:?}", other.map(|r| r.label())),
    }
}

/// A file the host passed through QEMU's fw_cfg (`-fw_cfg name=<name>,file=...`), read with
/// the I/O ports init holds (selector 0x510, data 0x511). Only under a hypervisor: on bare
/// metal those ports belong to something else.
fn fw_cfg_file(name: &str) -> Option<Vec<u8>> {
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 31) == 0 {
        return None;
    }
    use prism_abi::Syscall;
    use prism_rt::sys::{syscall3, syscall4};
    let select = |key: u16| {
        let _ = syscall4(Syscall::IoPortOut, slots::IO_PORTS as u64, 0x510, 2, key as u64);
    };
    let read = |n: usize| -> Vec<u8> { (0..n).map(|_| syscall3(Syscall::IoPortIn, slots::IO_PORTS as u64, 0x511, 1) as u8).collect() };
    select(0);
    if read(4) != b"QEMU" {
        return None;
    }
    select(0x19);
    let count = u32::from_be_bytes(read(4).try_into().ok()?);
    for _ in 0..count.min(512) {
        let e = read(64);
        let size = u32::from_be_bytes(e[0..4].try_into().ok()?) as usize;
        let key = u16::from_be_bytes(e[4..6].try_into().ok()?);
        let end = e[8..].iter().position(|&b| b == 0).map_or(64, |i| 8 + i);
        if &e[8..end] == name.as_bytes() {
            select(key);
            return Some(read(size.min(4096)));
        }
    }
    None
}

/// Load an ELF into a new process with the given grants, start its first thread.
fn spawn(elf_bytes: &[u8], name: &str, args: &str, fb: &FramebufferInfo, grants: &[Grant]) -> Result<CapSlot, String> {
    let elf = prism_elf::Elf::parse(elf_bytes).map_err(|e| alloc::format!("{e:?}"))?;
    let pages = elf.page_count();
    let (image, image_va) = mem::alloc_mapped(pages).map_err(|e| alloc::format!("image frames: {e:?}"))?;
    // SAFETY: we just mapped `pages` writable pages at image_va.
    let image_bytes = unsafe { core::slice::from_raw_parts_mut(image_va as *mut u8, (pages * PAGE_SIZE) as usize) };
    let load_base = if elf.pie { 0x0000_0000_0040_0000 } else { elf.image_start };
    let entry_point = elf.populate(image_bytes, load_base).map_err(|e| alloc::format!("relocate: {e:?}"))?;

    // linuxd holds a frame capability per populated chunk of every program's memory: the
    // most slots a process may have. procd gets as many to pass on to linuxd instances (a
    // child never gets more than its creator). Every other service: the default.
    let cap_slots = if name == "linuxd" || name == "procd" { prism_abi::CAP_SLOTS_MAX } else { 0 };
    // init's services are the system's: they may read the kernel's diagnostics and log.
    // procd and the node-wide linuxd create processes (programs; Linux programs' forks).
    let flags = if name == "linuxd" || name == "procd" { ProcFlags::DIAGNOSTICS | ProcFlags::SPAWN } else { ProcFlags::DIAGNOSTICS };
    let process = thread::process_create_with_slots(flags, cap_slots).map_err(|e| alloc::format!("process: {e:?}"))?;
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
        mem::map_into(process, image, load_base + page * PAGE_SIZE, rights, page, 1).map_err(|e| alloc::format!("map image: {e:?}"))?;
    }
    let _ = mem::unmap_from(0, image_va, pages);

    let stack_pages = INIT_STACK_SIZE / PAGE_SIZE;
    let stack = mem::alloc_frames(stack_pages).map_err(|e| alloc::format!("stack: {e:?}"))?;
    mem::map_into(process, stack, INIT_STACK_TOP - INIT_STACK_SIZE, Rights::RW, 0, stack_pages).map_err(|e| alloc::format!("map stack: {e:?}"))?;

    let (info_frame, info_va) = mem::alloc_mapped(1).map_err(|e| alloc::format!("info page: {e:?}"))?;
    let mut pi = ProgramInfo {
        magic: PROGRAM_INFO_MAGIC,
        framebuffer: *fb,
        ramdisk_len: 0,
        ramdisk_frames: 0,
        memory_pool_frames: 0,
        args_len: args.len().min(prism_abi::ARGS_MAX) as u32,
        args: [0; prism_abi::ARGS_MAX],
        node_len: 0,
        node: [0; 32],
    };
    pi.args[..args.len().min(prism_abi::ARGS_MAX)].copy_from_slice(&args.as_bytes()[..args.len().min(prism_abi::ARGS_MAX)]);
    // SAFETY: fresh writable page large enough for ProgramInfo.
    unsafe { (info_va as *mut ProgramInfo).write(pi) };
    let _ = mem::unmap_from(0, info_va, 1);
    mem::map_into(process, info_frame, PROGRAM_INFO_ADDR, Rights::READ, 0, 1).map_err(|e| alloc::format!("map info: {e:?}"))?;

    cap::copy(process, process, slots::SELF_PROCESS, Rights::ALL).map_err(|e| alloc::format!("self cap: {e:?}"))?;
    for Grant(src, dst, rights) in grants {
        cap::copy(process, *src, *dst, *rights).map_err(|e| alloc::format!("grant {src}->{dst}: {e:?}"))?;
    }

    let ipc_frame = mem::alloc_frames(1).map_err(|e| alloc::format!("ipc frame: {e:?}"))?;
    let t = thread::create(process, entry_point, INIT_STACK_TOP - 8, 0, ipc_frame).map_err(|e| alloc::format!("thread: {e:?}"))?;
    let _ = thread::set_priority(t, 12);
    thread::start(t).map_err(|e| alloc::format!("start: {e:?}"))?;
    let _ = cap::delete(t);
    Ok(process)
}
