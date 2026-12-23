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

/// The measurements the secret is sealed to: the firmware (0), the boot loader (4) and
/// the secure boot state (7). The kernel and the ramdisk are not measured by the firmware,
/// so an update of PrismOS keeps the seal; what it protects is disks taken out of the
/// machine and a machine started by another loader, not an edited boot partition.
pub const PCRS: u32 = 1 << 0 | 1 << 4 | 1 << 7;
/// The host record's line that keeps what the TPM returned.
pub const SLOT: &str = "tpm-slot";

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

/// The secret the TPM keeps for this machine, if the host record has a slot and the TPM
/// gives it. None, with the reason said, when there is no TPM, no slot, or the TPM refuses.
pub fn unlock() -> Option<Vec<u8>> {
    let text = crate::host::internal(SLOT)?;
    let Some(sealed) = Sealed::from_text(&text) else {
        dprintln!("init: the host record's TPM slot is not readable; the node waits to be unlocked");
        return None;
    };
    let Some(mut tpm) = Crb::open() else {
        dprintln!("init: a TPM slot and no TPM (the disk came from another machine?); the node waits to be unlocked");
        return None;
    };
    match prism_tpm::unseal(&mut tpm, &sealed) {
        Ok(secret) => {
            dprintln!("init: the TPM gave the store's secret (boot measurements unchanged)");
            Some(secret)
        }
        Err(prism_tpm::Error::Tpm(code)) if code & 0xFF == prism_tpm::RC_POLICY_FAIL & 0xFF || code == prism_tpm::RC_VALUE_PCR => {
            dprintln!("init: the TPM keeps the store's secret back: the firmware or boot loader is not what it was sealed to (TPM code {code:#x}); the node waits to be unlocked");
            None
        }
        // The TPM's integrity check on what was kept (response code 0x1F on a parameter):
        // sealed by another TPM, or by this one before it was cleared.
        Err(prism_tpm::Error::Tpm(code)) if code & 0xBF == 0x9F => {
            dprintln!("init: this TPM is not the one the store's secret was sealed to, or it was cleared since (TPM code {code:#x}); the node waits to be unlocked");
            None
        }
        Err(e) => {
            dprintln!("init: the TPM did not give the store's secret ({e:?}); the node waits to be unlocked");
            None
        }
    }
}

/// Seal `secret` to this machine's TPM and keep the result in the host record, so that
/// the next start needs nobody. Says what it did; a machine without a TPM is told once.
pub fn keep(secret: &[u8]) {
    let Some(mut tpm) = Crb::open() else {
        dprintln!("init: no TPM here: this node will wait to be unlocked at every start");
        return;
    };
    let _ = prism_tpm::startup(&mut tpm);
    match prism_tpm::seal(&mut tpm, secret, PCRS) {
        Ok(sealed) => match crate::host::set_internal(SLOT, Some(&sealed.to_text())) {
            Ok(()) => dprintln!("init: the store's secret is sealed to this machine's TPM (PCRs 0, 4, 7): the next start unlocks by itself"),
            Err(e) => dprintln!("init: the secret was sealed but could not be kept ({e}): this node will wait to be unlocked"),
        },
        Err(e) => dprintln!("init: the TPM did not seal the store's secret ({e:?}): this node will wait to be unlocked"),
    }
}

/// Close the unseal for this start (review 4, M5): after the one unseal, or after the
/// seal, a PCR of the slot's policy is extended, and nothing that runs later gets the
/// secret from the TPM with the slot's text, until the machine is reset. Once a start;
/// a machine with no slot has nothing to close.
pub fn close() {
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let Some(sealed) = crate::host::internal(SLOT).and_then(|t| Sealed::from_text(&t)) else { return };
    if DONE.swap(true, core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let Some(mut tpm) = Crb::open() else { return };
    match prism_tpm::close(&mut tpm, sealed.pcrs | PCRS) {
        Ok(()) => dprintln!("init: the TPM gives the store's secret to nobody else until the next start (PCR {} extended)", (sealed.pcrs | PCRS).trailing_zeros()),
        Err(e) => dprintln!("init: the TPM's unseal could not be closed for this start ({e:?}): a driver that reaches the TPM could unseal the slot again"),
    }
}

/// For tests (the hypervisor's `opt/prism/tpm-unseal-again` = 1, so never on a machine):
/// after `close`, ask the TPM for the slot's secret once more and say what it answered.
/// What must come back is a policy failure: the slot's policy names a PCR that no longer
/// has the value it was sealed to.
pub fn unseal_again() {
    let Some(sealed) = crate::host::internal(SLOT).and_then(|t| Sealed::from_text(&t)) else {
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

/// Forget the slot (`unlock = person`).
pub fn forget() {
    if crate::host::internal(SLOT).is_some() {
        match crate::host::set_internal(SLOT, None) {
            Ok(()) => dprintln!("init: unlock = person: the TPM slot is removed from the host record"),
            Err(e) => dprintln!("init: the TPM slot could not be removed ({e})"),
        }
    }
}
