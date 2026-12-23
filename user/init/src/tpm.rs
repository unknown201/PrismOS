//! The machine's TPM, and the store's secret kept by it (single-guest roadmap, Section
//! 6.2; Josh, 2026-11-29: the machine unlocks itself, by the TPM by default).
//!
//! A machine on the metal has no host to hand it the cluster secret. Once a person has
//! unlocked it, the secret is sealed to the TPM under the boot measurements of that
//! moment (`prism-tpm`), and what the TPM returns is kept in the host record (it is no
//! secret: only this TPM, with the same firmware and boot loader measured, gives the
//! secret back). At every later start init asks the TPM before it would go to setup
//! mode. A changed firmware or boot loader gets no secret: the node waits at its unlock
//! page as before, and seals again once a person has unlocked it.
//!
//! The TPM is reached through the Command Response Buffer interface (TCG PC Client
//! Platform TPM Profile, 6.5.3): registers and a buffer in memory at a fixed address. A
//! firmware TPM (Intel PTT, AMD fTPM) and QEMU's `tpm-crb` are that. The older FIFO
//! interface of discrete chips is recognised and not driven.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::Rights;
use prism_rt::{dprintln, mem, sys};
use core::sync::atomic::{AtomicU8, Ordering};
use spin::Mutex;
use prism_tpm::{Sealed, Transport};

/// Locality 0's registers.
const BASE: u64 = 0xFED4_0000;
const PAGES: u64 = 1;
const LOC_STATE: usize = 0x00;
const LOC_CTRL: usize = 0x08;
const INTERFACE_ID: usize = 0x30;
const CTRL_REQ: usize = 0x40;
const CTRL_STS: usize = 0x44;
const CTRL_START: usize = 0x4C;
const CMD_SIZE: usize = 0x58;
const CMD_ADDR: usize = 0x5C;
const RSP_SIZE: usize = 0x64;
const RSP_ADDR: usize = 0x68;

/// The measurements a slot of the first kind is sealed to: the firmware (0), the boot
/// loader (4) and the secure boot state (7). The kernel and the ramdisk are in none of
/// them: such a slot protects disks taken out of the machine and a machine started by
/// another loader, not an edited boot partition.
pub const PCRS: u32 = 1 << 0 | 1 << 4 | 1 << 7;
/// A measured slot's (security review 4, M5 C; docs/proposals/2026-12-23-tpm-measured-
/// unlock.md): and PCR 9, which the first stage of a measured start (`boot/prism-boot`)
/// extends with the loader, the kernel, the ramdisk and the loader's settings.
pub const PCRS_MEASURED: u32 = PCRS | 1 << prism_tpm::PCR_BOOT;
/// The host record's line that keeps what the TPM returned.
pub const SLOT: &str = "tpm-slot";
/// A slot sealed ahead, to the measurements the next start will have after the kernel on
/// the boot partition was replaced. The start it opens at makes it the slot.
pub const NEXT: &str = "tpm-slot-next";
/// The PCR values the slot was sealed to (0, 4, 7, 9, in hex), for one purpose: to say
/// which of them changed when the TPM refuses. Nothing is decided by it.
pub const SEALED_TO: &str = "tpm-sealed-to";

/// Why the TPM kept the secret back at this start, for the unlock page and the audit trail.
static REASON: Mutex<Option<String>> = Mutex::new(None);
/// What this start's unseal opened with: 0 nothing, 1 the slot, 2 the slot sealed ahead;
/// and 4 when that slot names no kernel (the first kind).
static OPENED: AtomicU8 = AtomicU8::new(0);

pub struct Crb {
    va: u64,
}

impl Crb {
    fn r32(&self, at: usize) -> u32 {
        // SAFETY: `at` is inside the page mapped at va for this process's lifetime.
        unsafe { core::ptr::read_volatile((self.va + at as u64) as *const u32) }
    }
    fn w32(&self, at: usize, v: u32) {
        // SAFETY: as r32.
        unsafe { core::ptr::write_volatile((self.va + at as u64) as *mut u32, v) }
    }

    fn until(&self, ms: u64, done: impl Fn(&Crb) -> bool) -> bool {
        let until = sys::uptime_ms() + ms;
        while !done(self) {
            if sys::uptime_ms() > until {
                return false;
            }
            sys::yield_now();
        }
        true
    }

    /// The machine's TPM, if it has one that speaks the CRB interface.
    pub fn open() -> Option<Crb> {
        let cap = mem::devmem_create(BASE, PAGES).ok()?;
        let va = mem::map_frame(cap, PAGES, Rights::RW).ok()?;
        let t = Crb { va };
        let id = t.r32(INTERFACE_ID);
        // Nothing there reads as all ones (or zeros); interface type 1 is CRB, 0 the FIFO.
        if id == 0xFFFF_FFFF || id == 0 {
            return None;
        }
        if id & 0xF != 1 {
            dprintln!("init: this machine's TPM speaks the FIFO interface (id {id:#x}), which is not driven: no TPM unlock");
            return None;
        }
        Some(t)
    }
}

impl Transport for Crb {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        // The buffers are in the same page as the registers on everything this drives.
        let within = |addr: u64, len: usize| addr >= BASE && addr.checked_add(len as u64).is_some_and(|end| end <= BASE + PAGES * 4096);
        // Locality 0, then ready for a command.
        self.w32(LOC_CTRL, 1);
        if !self.until(2000, |t| t.r32(LOC_STATE) & 1 << 1 != 0) {
            return Err(String::from("the TPM did not grant its locality"));
        }
        self.w32(CTRL_REQ, 1);
        if !self.until(2000, |t| t.r32(CTRL_REQ) & 1 == 0) {
            return Err(String::from("the TPM did not become ready"));
        }
        let (cmd_at, cmd_size) = (self.r32(CMD_ADDR) as u64 | (self.r32(CMD_ADDR + 4) as u64) << 32, self.r32(CMD_SIZE) as usize);
        let (rsp_at, rsp_size) = (self.r32(RSP_ADDR) as u64 | (self.r32(RSP_ADDR + 4) as u64) << 32, self.r32(RSP_SIZE) as usize);
        if !within(cmd_at, cmd_size) || !within(rsp_at, rsp_size) || command.len() > cmd_size || rsp_size < 10 {
            return Err(alloc::format!("the TPM's buffers are not where this driver reads them (command {cmd_at:#x}+{cmd_size}, answer {rsp_at:#x}+{rsp_size})"));
        }
        let buffer = |at: u64| (self.va + (at - BASE)) as *mut u8;
        for (i, b) in command.iter().enumerate() {
            // SAFETY: inside the mapped page (checked above).
            unsafe { core::ptr::write_volatile(buffer(cmd_at).add(i), *b) };
        }
        self.w32(CTRL_START, 1);
        // Making a key takes the longest: seconds on a slow firmware TPM.
        if !self.until(60_000, |t| t.r32(CTRL_START) & 1 == 0) {
            return Err(String::from("the TPM did not answer within a minute"));
        }
        if self.r32(CTRL_STS) & 1 != 0 {
            return Err(String::from("the TPM reports an interface error"));
        }
        let read = |i: usize| unsafe { core::ptr::read_volatile(buffer(rsp_at).add(i)) };
        let size = u32::from_be_bytes([read(2), read(3), read(4), read(5)]) as usize;
        if !(10..=rsp_size).contains(&size) {
            return Err(alloc::format!("the TPM's answer says it is {size} bytes"));
        }
        let answer = (0..size).map(read).collect();
        // Idle again, and the locality given back.
        self.w32(CTRL_REQ, 2);
        self.w32(LOC_CTRL, 2);
        Ok(answer)
    }
}

/// What the first stage of a measured start hashes, worked out again from the boot
/// partition as it is now: the loader, the kernel's slot, the ramdisk, and the loader's
/// settings (or the word that stands for none). None: no `loader.efi`, so this is not
/// the image of a measured start (and nothing more is read).
fn boot_files() -> Option<[[u8; 32]; 4]> {
    let t0 = sys::uptime_ms();
    let loader = crate::host::esp_digest("loader.efi").ok()?;
    let rest = (|| Ok::<_, String>([loader, crate::host::esp_digest("kernel-x86_64")?, crate::host::esp_digest("ramdisk")?]))();
    let [loader, kernel, ramdisk] = match rest {
        Ok(d) => d,
        Err(e) => {
            dprintln!("init: the boot partition's kernel or ramdisk could not be read to work out its measurement ({e})");
            return None;
        }
    };
    let settings = crate::host::esp_digest("boot.json").unwrap_or_else(|_| prism_tpm::sha256(&[prism_tpm::NO_SETTINGS]));
    dprintln!("init: the boot partition's loader, kernel and ramdisk hashed in {} ms", sys::uptime_ms() - t0);
    Some([loader, kernel, ramdisk, settings])
}

/// For tests (the hypervisor's `opt/prism/boot-files` = 1, so never on a machine): say
/// what the first stage of a measured start would have hashed on this boot partition,
/// and the PCR 9 that gives. A test compares it with its own hashes of the image's files.
pub fn say_boot_files() {
    match boot_files() {
        Some(files) => dprintln!("init: test: boot files: loader {} kernel {} ramdisk {} settings {} pcr9 {}", hex(&files[0..1]), hex(&files[1..2]), hex(&files[2..3]), hex(&files[3..4]), hex(&[prism_tpm::measured(&files)])),
        None => dprintln!("init: test: boot files: this is not the image of a measured start (no loader.efi beside the kernel)"),
    }
}

/// Was this start measured? Only this counts: PCR 9, as the TPM reports it, is what the
/// first stage leaves for the files on the boot partition. A PCR 9 nothing extended, a
/// missing `loader.efi`, or files that give another value: not measured. Asked before
/// `close` (which extends PCR 9), and worked out once a start.
fn measured(tpm: &mut Crb) -> bool {
    static KNOWN: Mutex<Option<bool>> = Mutex::new(None);
    if let Some(known) = *KNOWN.lock() {
        return known;
    }
    let now = prism_tpm::pcr_read(tpm, 1 << prism_tpm::PCR_BOOT).ok().and_then(|v| v.first().copied());
    let is = match now {
        None => false,
        Some(v) if v == [0u8; 32] => false,
        Some(v) => match boot_files() {
            Some(files) if prism_tpm::measured(&files) == v => true,
            Some(_) => {
                dprintln!("init: PCR 9 is not what the files on the boot partition give: this start is not taken as measured");
                false
            }
            None => false,
        },
    };
    *KNOWN.lock() = Some(is);
    is
}

fn hex(values: &[[u8; 32]]) -> String {
    values.iter().flatten().map(|b| alloc::format!("{b:02x}")).collect()
}

fn slot(name: &str) -> Option<Option<Sealed>> {
    crate::host::internal(name).map(|text| Sealed::from_text(&text))
}

/// Why the TPM kept the slot's secret back, in a sentence a person can act on.
fn why(tpm: &mut Crb, sealed: &Sealed, e: &prism_tpm::Error) -> String {
    use prism_tpm::Error::Tpm;
    match *e {
        // The counter does not read what the slot names: a newer slot was made since.
        Tpm(code) if code == prism_tpm::RC_POLICY && sealed.counter.is_some() => {
            let now = prism_tpm::counter_read(tpm).ok().flatten();
            alloc::format!(
                "this slot is older than the newest one this TPM was given (it names {}, the TPM's counter reads {}): the boot partition was put back from a copy",
                sealed.counter.unwrap_or(0),
                now.map_or(String::from("nothing"), |n| alloc::format!("{n}"))
            )
        }
        Tpm(code) if code & 0xFF == prism_tpm::RC_POLICY_FAIL & 0xFF || code == prism_tpm::RC_VALUE_PCR => {
            // Which measurement changed, when the record says what the slot was sealed to.
            let was = crate::host::internal(SEALED_TO).unwrap_or_default();
            let now = prism_tpm::pcr_read(tpm, sealed.pcrs).map(|v| hex(&v)).unwrap_or_default();
            let n = sealed.pcrs.count_ones() as usize;
            let known = was.len() == n * 64 && now.len() == n * 64;
            let boot_at = (sealed.pcrs & ((1 << prism_tpm::PCR_BOOT) - 1)).count_ones() as usize * 64;
            let measured_slot = sealed.pcrs & 1 << prism_tpm::PCR_BOOT != 0;
            if known && measured_slot && was[..boot_at] == now[..boot_at] && was[boot_at..] != now[boot_at..] {
                alloc::format!("the kernel or boot image is not the one this machine sealed its secret to (an update from outside, or a change on the boot partition) (TPM code {code:#x})")
            } else if known && measured_slot && was[..boot_at] != now[..boot_at] && was[boot_at..] != now[boot_at..] {
                alloc::format!("the firmware or boot loader, and the kernel or boot image, are not what the secret was sealed to (TPM code {code:#x})")
            } else {
                alloc::format!("the firmware or boot loader is not what it was sealed to (TPM code {code:#x})")
            }
        }
        // The TPM's integrity check on what was kept (response code 0x1F on a parameter):
        // sealed by another TPM, or by this one before it was cleared.
        Tpm(code) if code & 0xBF == 0x9F => alloc::format!("this TPM is not the one the store's secret was sealed to, or it was cleared since (TPM code {code:#x})"),
        // The slot names the counter and the TPM has none.
        Tpm(code) if code & 0xFF == 0x8B && sealed.counter.is_some() => alloc::format!("this TPM has no counter, and the slot names one: the TPM was cleared since (TPM code {code:#x})"),
        ref other => alloc::format!("the TPM did not give the store's secret ({other:?})"),
    }
}

/// The secret the TPM keeps for this machine, if the host record has a slot and the TPM
/// gives it. None, with the reason said, when there is no TPM, no slot, or the TPM refuses.
pub fn unlock() -> Option<Vec<u8>> {
    // The slot, and the one sealed ahead for a new kernel, if there is one.
    let slots: Vec<(&str, Option<Sealed>)> = [SLOT, NEXT].into_iter().filter_map(|name| slot(name).map(|s| (name, s))).collect();
    if slots.is_empty() {
        return None;
    }
    let readable: Vec<(&str, Sealed)> = slots.into_iter().filter_map(|(name, s)| s.map(|s| (name, s))).collect();
    if readable.is_empty() {
        dprintln!("init: the host record's TPM slot is not readable; the node waits to be unlocked");
        return None;
    }
    let Some(mut tpm) = Crb::open() else {
        dprintln!("init: a TPM slot and no TPM (the disk came from another machine?); the node waits to be unlocked");
        return None;
    };
    let mut refused = None;
    for (name, sealed) in &readable {
        match prism_tpm::unseal(&mut tpm, sealed) {
            Ok(secret) => {
                let kind = if sealed.pcrs & 1 << prism_tpm::PCR_BOOT == 0 { 4 } else { 0 };
                OPENED.store(kind | if *name == NEXT { 2 } else { 1 }, Ordering::Relaxed);
                match (*name == NEXT, kind == 0) {
                    (true, _) => dprintln!("init: the TPM gave the store's secret, from the slot sealed ahead for this kernel"),
                    (false, true) => dprintln!("init: the TPM gave the store's secret (firmware, boot loader, kernel and boot image unchanged)"),
                    (false, false) => dprintln!("init: the TPM gave the store's secret (boot measurements unchanged)"),
                }
                return Some(secret);
            }
            // (What is said is about the slot, not the one sealed ahead.)
            Err(e) if refused.is_none() => refused = Some(why(&mut tpm, sealed, &e)),
            Err(_) => {}
        }
    }
    let reason = refused.unwrap_or_default();
    dprintln!("init: the TPM keeps the store's secret back: {reason}; the node waits to be unlocked");
    *REASON.lock() = Some(reason);
    None
}

/// Why the TPM kept the secret back at this start, if it did.
pub fn reason() -> Option<String> {
    REASON.lock().clone()
}

/// This start's unseal opened with a slot that names no kernel (the first kind).
pub fn opened_unmeasured() -> bool {
    OPENED.load(Ordering::Relaxed) & 4 != 0
}

/// This start's unseal opened with the slot sealed ahead: it is to be made the slot.
pub fn opened_ahead() -> bool {
    OPENED.load(Ordering::Relaxed) & 2 != 0
}

/// What `keep` did.
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Kept {
    /// No slot: no TPM, a refusal, or a start that is not measured on a machine that
    /// seals measured slots only.
    Nothing,
    /// A slot of the first kind (PCRs 0, 4, 7), as before there were measured starts.
    Unmeasured,
    /// A slot that names the kernel and the boot image, and the TPM's counter.
    Measured,
}

fn drop_lines(names: &[&str]) {
    for name in names {
        if crate::host::internal(name).is_some() {
            let _ = crate::host::set_internal(name, None);
        }
    }
}

/// Seal `secret` to this machine's TPM and keep the result in the host record, so that
/// the next start needs nobody. Says what it did; a machine without a TPM is told once.
///
/// A measured start gets a measured slot. A start that is not measured gets a slot of the
/// first kind, unless this machine sealed a measured one before (`measured_only`, which
/// the store remembers): then it gets none. Otherwise taking the first stage off the
/// boot partition and waiting for a person to unlock would bring the weaker slot back.
pub fn keep(secret: &[u8], measured_only: bool) -> Kept {
    let Some(mut tpm) = Crb::open() else {
        dprintln!("init: no TPM here: this node will wait to be unlocked at every start");
        return Kept::Nothing;
    };
    let _ = prism_tpm::startup(&mut tpm);
    if !measured(&mut tpm) {
        if measured_only {
            dprintln!("init: the boot partition has no measuring first stage any more, and this machine seals its secret only to a measured kernel: nothing is sealed, and a person unlocks at every start until the image is put right (`svc host set unlock tpm-unmeasured` goes back to the first kind of slot on purpose)");
            drop_lines(&[SLOT, NEXT, SEALED_TO]);
            return Kept::Nothing;
        }
        return match prism_tpm::seal(&mut tpm, secret, PCRS) {
            Ok(sealed) => match crate::host::set_internal(SLOT, Some(&sealed.to_text())) {
                Ok(()) => {
                    dprintln!("init: the store's secret is sealed to this machine's TPM (PCRs 0, 4, 7): the next start unlocks by itself");
                    Kept::Unmeasured
                }
                Err(e) => {
                    dprintln!("init: the secret was sealed but could not be kept ({e}): this node will wait to be unlocked");
                    Kept::Nothing
                }
            },
            Err(e) => {
                dprintln!("init: the TPM did not seal the store's secret ({e:?}): this node will wait to be unlocked");
                Kept::Nothing
            }
        };
    }
    // The counter: what it reads now (made, and counted once, if this TPM has none). The
    // slot names the next value, and the counter moves there once the slot is written:
    // every slot made before is dead from then on.
    let counter = match prism_tpm::counter_read(&mut tpm) {
        Ok(Some(n)) => Some(n),
        _ => prism_tpm::counter_increment(&mut tpm).ok(),
    };
    if counter.is_none() {
        dprintln!("init: this TPM lets no counter be made (its owner authorization is set?): the slot is sealed without one, and an older slot put back would still be honoured");
    }
    let values = prism_tpm::pcr_read(&mut tpm, PCRS_MEASURED).unwrap_or_default();
    let sealed = match prism_tpm::seal_to(&mut tpm, secret, PCRS_MEASURED, None, counter.map(|n| n + 1)) {
        Ok(s) => s,
        Err(e) => {
            dprintln!("init: the TPM did not seal the store's secret ({e:?}): this node will wait to be unlocked");
            return Kept::Nothing;
        }
    };
    if let Err(e) = crate::host::set_internal(SLOT, Some(&sealed.to_text())) {
        dprintln!("init: the secret was sealed but could not be kept ({e}): this node will wait to be unlocked");
        return Kept::Nothing;
    }
    drop_lines(&[NEXT]);
    let _ = crate::host::set_internal(SEALED_TO, Some(&hex(&values)));
    match counter {
        Some(n) => match prism_tpm::counter_increment(&mut tpm) {
            Ok(now) if now == n + 1 => dprintln!("init: the store's secret is sealed to this machine's TPM (PCRs 0, 4, 7 and 9: firmware, boot loader, kernel and boot image; counter {now}): the next start unlocks by itself, and every older slot is dead"),
            other => dprintln!("init: the secret is sealed for counter {}, and the TPM's counter did not move there ({other:?}): this node will wait to be unlocked at the next start", n + 1),
        },
        None => dprintln!("init: the store's secret is sealed to this machine's TPM (PCRs 0, 4, 7 and 9: firmware, boot loader, kernel and boot image; no counter): the next start unlocks by itself"),
    }
    Kept::Measured
}

/// The kernel on the boot partition was replaced on the running machine (a kernel
/// package): seal `secret` ahead, to the measurements the next start will have, so that
/// it unlocks by itself. Worked out from the files as they are on the disk now, after
/// the write; the firmware's and the boot loader's PCRs are this start's. The slot
/// itself stays: if the new kernel is never started, the machine still opens with it.
/// Only a machine with a measured slot has anything to do here. What was done.
pub fn seal_ahead(secret: &[u8]) -> String {
    let Some(Some(current)) = slot(SLOT) else { return String::from("no TPM slot: nothing to seal ahead") };
    if current.pcrs & 1 << prism_tpm::PCR_BOOT == 0 {
        return String::from("the TPM slot names no kernel: nothing to seal ahead");
    }
    if secret.is_empty() {
        return String::from("no secret to seal ahead");
    }
    let said = (|| -> Result<String, String> {
        let mut tpm = Crb::open().ok_or("no TPM")?;
        let files = boot_files().ok_or("the boot partition's files could not be hashed")?;
        let boot = prism_tpm::pcr_read(&mut tpm, PCRS).map_err(|e| alloc::format!("PCRs not read: {e:?}"))?;
        if boot.len() != 3 {
            return Err(String::from("PCRs not read"));
        }
        let values = [boot[0], boot[1], boot[2], prism_tpm::measured(&files)];
        // The counter as the slot names it: what the TPM reads until the next start
        // seals afresh and moves it on.
        let sealed = prism_tpm::seal_to(&mut tpm, secret, PCRS_MEASURED, Some(&prism_tpm::pcr_digest(&values)), current.counter).map_err(|e| alloc::format!("the TPM did not seal: {e:?}"))?;
        crate::host::set_internal(NEXT, Some(&sealed.to_text()))?;
        Ok(String::from("the store's secret is sealed ahead to the new kernel's measurement: the next start unlocks by itself"))
    })();
    match said {
        Ok(s) => s,
        Err(e) => {
            drop_lines(&[NEXT]);
            alloc::format!("nothing sealed ahead ({e}): a person unlocks once after the restart")
        }
    }
}

/// Close the unseal for this start (review 4, M5): after the one unseal, or after the
/// seal, a PCR of the slot's policy is extended, and nothing that runs later gets the
/// secret from the TPM with the slot's text, until the machine is reset. Once a start;
/// a machine with no slot has nothing to close. For a measured slot the PCR is 9: the
/// firmware's and the boot loader's keep this start's values, which sealing ahead reads.
pub fn close() {
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let Some(Some(sealed)) = slot(SLOT) else { return };
    if DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(mut tpm) = Crb::open() else { return };
    let pcrs = if sealed.pcrs & 1 << prism_tpm::PCR_BOOT != 0 { 1 << prism_tpm::PCR_BOOT } else { sealed.pcrs | PCRS };
    match prism_tpm::close(&mut tpm, pcrs) {
        Ok(()) => dprintln!("init: the TPM gives the store's secret to nobody else until the next start (PCR {} extended)", pcrs.trailing_zeros()),
        Err(e) => dprintln!("init: the TPM's unseal could not be closed for this start ({e:?}): a driver that reaches the TPM could unseal the slot again"),
    }
}

/// For tests (the hypervisor's `opt/prism/tpm-unseal-again` = 1, so never on a machine):
/// after `close`, ask the TPM for the slot's secret once more and say what it answered.
/// What must come back is a policy failure: the slot's policy names a PCR that no longer
/// has the value it was sealed to.
pub fn unseal_again() {
    let Some(Some(sealed)) = slot(SLOT) else {
        dprintln!("init: test: no TPM slot to unseal a second time");
        return;
    };
    let Some(mut tpm) = Crb::open() else {
        dprintln!("init: test: no TPM to unseal a second time");
        return;
    };
    match prism_tpm::unseal(&mut tpm, &sealed) {
        Ok(_) => dprintln!("init: test: A SECOND UNSEAL IN THIS START GAVE THE SECRET: the unseal is not closed"),
        Err(prism_tpm::Error::Tpm(code)) if code & 0xFF == prism_tpm::RC_POLICY_FAIL & 0xFF || code == prism_tpm::RC_VALUE_PCR => {
            dprintln!("init: test: a second unseal in this start is refused by the TPM: policy failure (TPM code {code:#x})")
        }
        Err(e) => dprintln!("init: test: a second unseal in this start failed otherwise ({e:?})"),
    }
}

/// Forget the slots (`unlock = person`, or a slot that should not have opened). A
/// measured slot's counter moves on, so a copy of it put back opens nothing.
pub fn forget(why: &str) {
    let counted = [SLOT, NEXT].iter().any(|name| matches!(slot(name), Some(Some(s)) if s.counter.is_some()));
    if slot(SLOT).is_none() && slot(NEXT).is_none() {
        return;
    }
    let removed = crate::host::set_internal(SLOT, None);
    drop_lines(&[NEXT, SEALED_TO]);
    match removed {
        Ok(()) => dprintln!("init: {why}: the TPM slot is removed from the host record"),
        Err(e) => dprintln!("init: the TPM slot could not be removed ({e})"),
    }
    if counted {
        if let Some(mut tpm) = Crb::open() {
            match prism_tpm::counter_increment(&mut tpm) {
                Ok(n) => dprintln!("init: the TPM's counter moved on to {n}: a copy of that slot opens nothing"),
                Err(e) => dprintln!("init: the TPM's counter did not move on ({e:?}): a copy of that slot put back would still open"),
            }
        }
    }
}
