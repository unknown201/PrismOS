//! Falcon microcontrollers (the GSP's and SEC2's), as nouveau's `nvkm/falcon/gm200.c` and
//! nova-core drive them on Turing: reset through the engine register, programmed-I/O loads
//! into IMEM and DMEM, start, wait for the halt, and the two mailboxes.

use alloc::string::String;

use prism_rt::sys;

use crate::Bar;

pub const GSP_BASE: u32 = 0x11_0000;
pub const SEC2_BASE: u32 = 0x84_0000;

// Register offsets within a falcon's 4 KiB window.
const IRQMCLR: u32 = 0x014;
const MAILBOX0: u32 = 0x040;
const MAILBOX1: u32 = 0x044;
const IRQDEST: u32 = 0x048;
const OS: u32 = 0x080;
const RM: u32 = 0x084;
const CPUCTL: u32 = 0x100;
const BOOTVEC: u32 = 0x104;
const HWCFG: u32 = 0x108;
const DMACTL: u32 = 0x10C;
const CPUCTL_ALIAS: u32 = 0x130;
const IMEMC: u32 = 0x180;
const IMEMD: u32 = 0x184;
const IMEMT: u32 = 0x188;
const DMEMC: u32 = 0x1C0;
const DMEMD: u32 = 0x1C4;
const ENGINE: u32 = 0x3C0;
const FBIF_TRANSCFG: u32 = 0x600;
const FBIF_CTL: u32 = 0x624;
/// The RISC-V core's status (the second register window, 0x1000 further).
const RISCV_STATUS: u32 = 0x1240;

pub struct Falcon<'a> {
    bar0: &'a Bar,
    base: u32,
    pub name: &'static str,
}

/// Spin until `cond` holds or `us` microseconds pass.
pub fn wait(us: u64, mut cond: impl FnMut() -> bool) -> bool {
    let t0 = sys::uptime_us();
    loop {
        if cond() {
            return true;
        }
        if sys::uptime_us() - t0 > us {
            return cond();
        }
        sys::yield_now();
    }
}

pub fn delay_us(us: u64) {
    let t0 = sys::uptime_us();
    while sys::uptime_us() - t0 < us {
        core::hint::spin_loop();
    }
}

impl<'a> Falcon<'a> {
    pub fn new(bar0: &'a Bar, base: u32, name: &'static str) -> Falcon<'a> {
        Falcon { bar0, base, name }
    }

    pub fn rd(&self, off: u32) -> u32 {
        self.bar0.rd32(self.base + off)
    }

    pub fn wr(&self, off: u32, v: u32) {
        self.bar0.wr32(self.base + off, v)
    }

    pub fn mask(&self, off: u32, mask: u32, v: u32) {
        let cur = self.rd(off);
        self.wr(off, (cur & !mask) | v);
    }

    /// Bytes of IMEM, from HWCFG.
    pub fn code_limit(&self) -> u32 {
        (self.rd(HWCFG) & 0x1FF) << 8
    }

    fn wait_mem_scrubbing(&self) -> Result<(), String> {
        if !wait(10_000, || self.rd(DMACTL) & 0x6 == 0) {
            return Err(alloc::format!("{}: memory scrubbing did not finish", self.name));
        }
        Ok(())
    }

    /// Engine reset (the falcon's own reset bit), then wait for the scrub and record BOOT_0
    /// in the RM register, as nova does.
    pub fn reset(&self) -> Result<(), String> {
        // Quiet it first: no interrupt destinations, every interrupt cleared.
        self.mask(IRQDEST, 0x3, 0);
        self.wr(IRQMCLR, 0xFFFF_FFFF);
        self.mask(ENGINE, 1, 1);
        delay_us(10);
        self.mask(ENGINE, 1, 0);
        self.wait_mem_scrubbing()?;
        self.wr(RM, self.bar0.rd32(0));
        Ok(())
    }

    /// Prepare for a PIO load: physical DMA without a context allowed, DMA control cleared.
    pub fn load_prepare(&self) {
        self.mask(FBIF_CTL, 0x80, 0x80);
        self.wr(DMACTL, 0);
    }

    /// Write `data` (a multiple of 256 bytes) into IMEM at `dst`, tagging each 256-byte
    /// block from `tag` on. `secure` marks the blocks as secure code.
    pub fn pio_imem(&self, data: &[u8], dst: u32, tag: u16, secure: bool) -> Result<(), String> {
        if !data.len().is_multiple_of(256) || data.is_empty() {
            return Err(alloc::format!("{}: IMEM load of {} bytes is not a multiple of 256", self.name, data.len()));
        }
        self.wr(IMEMC, (if secure { 1 << 28 } else { 0 }) | (1 << 24) | dst);
        for (i, block) in data.chunks(256).enumerate() {
            self.wr(IMEMT, tag as u32 + i as u32);
            for w in block.chunks(4) {
                self.wr(IMEMD, u32::from_le_bytes(w.try_into().unwrap()));
            }
        }
        Ok(())
    }

    /// Write `data` (a multiple of 4 bytes) into DMEM at `dst`.
    pub fn pio_dmem(&self, data: &[u8], dst: u32) -> Result<(), String> {
        if !data.len().is_multiple_of(4) {
            return Err(alloc::format!("{}: DMEM load of {} bytes is not a multiple of 4", self.name, data.len()));
        }
        self.wr(DMEMC, (1 << 24) | dst);
        for w in data.chunks(4) {
            self.wr(DMEMD, u32::from_le_bytes(w.try_into().unwrap()));
        }
        Ok(())
    }

    /// FBIF transfer configuration slot `idx`: target bits 1:0, memory type bit 2.
    pub fn fbif_transcfg(&self, idx: u32, v: u32) {
        self.mask(FBIF_TRANSCFG + idx * 4, 0x7, v);
    }

    pub fn set_mailboxes(&self, m0: u32, m1: Option<u32>) {
        self.wr(MAILBOX0, m0);
        if let Some(m1) = m1 {
            self.wr(MAILBOX1, m1);
        }
    }

    pub fn mailboxes(&self) -> (u32, u32) {
        (self.rd(MAILBOX0), self.rd(MAILBOX1))
    }

    pub fn set_bootvec(&self, addr: u32) {
        self.wr(BOOTVEC, addr);
    }

    /// Start the CPU (through the alias register when the core asks for it).
    pub fn start(&self) {
        if self.rd(CPUCTL) & 0x40 != 0 {
            self.wr(CPUCTL_ALIAS, 0x2);
        } else {
            self.wr(CPUCTL, 0x2);
        }
    }

    pub fn halted(&self) -> bool {
        self.rd(CPUCTL) & 0x10 != 0
    }

    pub fn wait_halt(&self, us: u64) -> Result<(), String> {
        if !wait(us, || self.halted()) {
            return Err(alloc::format!("{}: did not halt (CPUCTL {:#x}, mailboxes {:#x} {:#x})", self.name, self.rd(CPUCTL), self.rd(MAILBOX0), self.rd(MAILBOX1)));
        }
        Ok(())
    }

    /// Run what was loaded: mailboxes in, start, halt, mailboxes out.
    pub fn boot(&self, bootvec: u32, m0: u32, m1: Option<u32>) -> Result<(u32, u32), String> {
        self.set_mailboxes(m0, m1);
        self.set_bootvec(bootvec);
        self.start();
        self.wait_halt(2_000_000)?;
        Ok(self.mailboxes())
    }

    pub fn write_os(&self, v: u32) {
        self.wr(OS, v);
    }

    pub fn riscv_active(&self) -> bool {
        self.rd(RISCV_STATUS) & 1 != 0
    }

    pub fn cpuctl(&self) -> u32 {
        self.rd(CPUCTL)
    }
}
