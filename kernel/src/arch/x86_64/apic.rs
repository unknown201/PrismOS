//! Local APIC (xAPIC MMIO; ADR-001 baseline has no x2APIC) and I/O APIC routing for the
//! legacy ISA interrupts we need before user-space drivers exist.

use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;
use x86_64::instructions::port::Port;
use x86_64::{PhysAddr, VirtAddr};

use crate::boot::BootInfo;
use super::idt::{VECTOR_SPURIOUS, VECTOR_TIMER};

const IA32_APIC_BASE: u32 = 0x1B;
const IOAPIC_DEFAULT_PHYS: u64 = 0xFEC0_0000;

// Local APIC register offsets.
const LAPIC_ID: u32 = 0x020;
const LAPIC_EOI: u32 = 0x0B0;
const LAPIC_ICR_LOW: u32 = 0x300;
const LAPIC_ICR_HIGH: u32 = 0x310;
const LAPIC_SVR: u32 = 0x0F0;
const LAPIC_LVT_TIMER: u32 = 0x320;
const LAPIC_TIMER_INIT: u32 = 0x380;
const LAPIC_TIMER_CUR: u32 = 0x390;
const LAPIC_TIMER_DIV: u32 = 0x3E0;

const TIMER_PERIODIC: u32 = 1 << 17;

/// Scheduler tick rate.
pub const TICK_HZ: u64 = 1000;

static LAPIC_BASE: Once<VirtAddr> = Once::new();
static IOAPIC_BASE: Once<VirtAddr> = Once::new();
static BSP_LAPIC_ID: Once<u32> = Once::new();
static TICKS: AtomicU64 = AtomicU64::new(0);
/// Timer count per scheduler tick, from the bootstrap CPU's calibration (the APs reuse it).
static PER_TICK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn lapic_read(reg: u32) -> u32 {
    let base = *LAPIC_BASE.get().expect("lapic not initialised");
    // SAFETY: LAPIC registers are 32-bit, 16-byte aligned MMIO within the mapped page.
    unsafe { core::ptr::read_volatile((base + reg as u64).as_ptr::<u32>()) }
}

fn lapic_write(reg: u32, value: u32) {
    let base = *LAPIC_BASE.get().expect("lapic not initialised");
    // SAFETY: see lapic_read.
    unsafe { core::ptr::write_volatile((base + reg as u64).as_mut_ptr::<u32>(), value) }
}

fn ioapic_read(reg: u32) -> u32 {
    let base = *IOAPIC_BASE.get().expect("ioapic not initialised");
    // SAFETY: IOREGSEL at +0, IOWIN at +0x10, both 32-bit MMIO.
    unsafe {
        core::ptr::write_volatile(base.as_mut_ptr::<u32>(), reg);
        core::ptr::read_volatile((base + 0x10u64).as_ptr::<u32>())
    }
}

fn ioapic_write(reg: u32, value: u32) {
    let base = *IOAPIC_BASE.get().expect("ioapic not initialised");
    // SAFETY: see ioapic_read.
    unsafe {
        core::ptr::write_volatile(base.as_mut_ptr::<u32>(), reg);
        core::ptr::write_volatile((base + 0x10u64).as_mut_ptr::<u32>(), value);
    }
}

/// Route a GSI to a vector on the bootstrap CPU, level-triggered, active-high. User-space
/// drivers cannot clear the device before the kernel's EOI, so the kernel masks the pin
/// when it delivers the interrupt and `unmask_gsi` (via `IrqAck`) re-enables it. Level
/// mode then re-fires if the device is still asserting. Polarity and trigger overrides
/// from ACPI come with MADT parsing.
pub fn route_gsi(gsi: u8, vector: u8) {
    let lapic_id = *BSP_LAPIC_ID.get().expect("apic not initialised");
    let low = 0x10 + 2 * gsi as u32;
    ioapic_write(low + 1, lapic_id << 24);
    // fixed delivery, physical dest, active high, level-triggered (bit 15), unmasked
    ioapic_write(low, vector as u32 | (1 << 15));
}

pub fn mask_gsi(gsi: u8) {
    let low = 0x10 + 2 * gsi as u32;
    let v = ioapic_read(low);
    ioapic_write(low, v | (1 << 16));
}

pub fn unmask_gsi(gsi: u8) {
    let low = 0x10 + 2 * gsi as u32;
    let v = ioapic_read(low);
    ioapic_write(low, v & !(1 << 16));
}

fn disable_legacy_pic() {
    // Remap and mask both 8259s so stray legacy interrupts never hit our exception vectors.
    let mut a_cmd = Port::<u8>::new(0x20);
    let mut a_data = Port::<u8>::new(0x21);
    let mut b_cmd = Port::<u8>::new(0xA0);
    let mut b_data = Port::<u8>::new(0xA1);
    // SAFETY: standard 8259 initialisation sequence on the legacy ports.
    unsafe {
        a_cmd.write(0x11);
        b_cmd.write(0x11);
        a_data.write(0xF0);
        b_data.write(0xF8);
        a_data.write(4);
        b_data.write(2);
        a_data.write(1);
        b_data.write(1);
        a_data.write(0xFF);
        b_data.write(0xFF);
    }
}

pub fn init(info: &BootInfo) {
    disable_legacy_pic();

    // SAFETY: reading IA32_APIC_BASE is always permitted in ring 0 on x86_64.
    let apic_base_msr = unsafe { x86_64::registers::model_specific::Msr::new(IA32_APIC_BASE).read() };
    let lapic_phys = PhysAddr::new(apic_base_msr & 0xF_FFFF_F000);
    // Make sure the APIC is globally enabled (bit 11) and in xAPIC mode (bit 10 clear).
    // SAFETY: we only set the enable bit and preserve the base address.
    unsafe {
        x86_64::registers::model_specific::Msr::new(IA32_APIC_BASE)
            .write((apic_base_msr | (1 << 11)) & !(1 << 10));
    }
    LAPIC_BASE.call_once(|| info.phys_to_virt(lapic_phys));
    IOAPIC_BASE.call_once(|| info.phys_to_virt(PhysAddr::new(IOAPIC_DEFAULT_PHYS)));

    // Spurious-interrupt vector register: enable the APIC (bit 8) with vector 0xFF.
    lapic_write(LAPIC_SVR, 0x100 | VECTOR_SPURIOUS as u32);

    let lapic_id = lapic_read(LAPIC_ID) >> 24;
    BSP_LAPIC_ID.call_once(|| lapic_id);

    // Timer and TSC: calibrate both against one PIT window so TICK_HZ and uptime are
    // real on both QEMU/TCG and KVM.
    lapic_write(LAPIC_TIMER_DIV, 0b0011); // divide by 16
    let (ticks_per_10ms, tsc_per_10ms) = calibrate_with_pit();
    super::tsc::calibrate(tsc_per_10ms, 10_000);
    let per_tick = (ticks_per_10ms * 100 / TICK_HZ as u32).max(1);
    PER_TICK.store(per_tick, Ordering::Relaxed);
    lapic_write(LAPIC_LVT_TIMER, TIMER_PERIODIC | VECTOR_TIMER as u32);
    lapic_write(LAPIC_TIMER_INIT, per_tick);

    crate::kprintln!(
        "apic: lapic {:#x} id {} ioapic {:#x} timer {} ticks/10ms, tsc {} MHz",
        lapic_phys.as_u64(),
        lapic_id,
        IOAPIC_DEFAULT_PHYS,
        ticks_per_10ms,
        super::tsc::per_us()
    );
}

/// Count APIC timer ticks and TSC cycles over a 10 ms PIT one-shot. The PIT is present on
/// every machine in the target tiers and needs no ACPI parsing.
fn calibrate_with_pit() -> (u32, u64) {
    let mut pit_cmd = Port::<u8>::new(0x43);
    let mut pit_ch2 = Port::<u8>::new(0x42);
    let mut port61 = Port::<u8>::new(0x61);
    // SAFETY: PIT channel 2 gate/speaker port programming, standard and side-effect free
    // apart from the speaker, which we keep off (bit 1 clear).
    unsafe {
        let v = port61.read();
        port61.write((v & 0xFD) | 0x01); // gate high, speaker off
        pit_cmd.write(0xB0); // channel 2, lo/hi, mode 0 (one-shot)
        let count: u16 = 11932; // 1.193182 MHz * 10 ms
        pit_ch2.write((count & 0xFF) as u8);
        pit_ch2.write((count >> 8) as u8);
        // Pulse the gate to start counting.
        let v = port61.read();
        port61.write(v & !0x01);
        port61.write(v | 0x01);

        lapic_write(LAPIC_TIMER_INIT, u32::MAX);
        let tsc0 = super::tsc::rdtsc();
        while port61.read() & 0x20 == 0 {
            core::hint::spin_loop();
        }
        let remaining = lapic_read(LAPIC_TIMER_CUR);
        let tsc1 = super::tsc::rdtsc();
        lapic_write(LAPIC_TIMER_INIT, 0);
        (u32::MAX - remaining, tsc1.wrapping_sub(tsc0))
    }
}

/// An AP's local APIC: enabled, with the same periodic tick as the bootstrap CPU.
pub fn init_ap() {
    lapic_write(LAPIC_SVR, 0x100 | VECTOR_SPURIOUS as u32);
    lapic_write(LAPIC_TIMER_DIV, 0b0011);
    lapic_write(LAPIC_LVT_TIMER, TIMER_PERIODIC | VECTOR_TIMER as u32);
    lapic_write(LAPIC_TIMER_INIT, PER_TICK.load(Ordering::Relaxed));
}

fn send_icr(apic_id: u32, low: u32) {
    lapic_write(LAPIC_ICR_HIGH, apic_id << 24);
    lapic_write(LAPIC_ICR_LOW, low);
    // Wait for delivery (bit 12, "send pending").
    while lapic_read(LAPIC_ICR_LOW) & (1 << 12) != 0 {
        core::hint::spin_loop();
    }
}

/// A fixed interrupt `vector` to the CPU with local APIC `apic_id`.
pub fn send_ipi(apic_id: u32, vector: u8) {
    send_icr(apic_id, vector as u32 | (1 << 14));
}

/// INIT, then STARTUP at page `page`; a second STARTUP only if the AP has not reached the
/// kernel (`arrived()`) 10 ms later.
pub fn start_ap(apic_id: u32, page: u8, arrived: impl Fn() -> bool) {
    send_icr(apic_id, 0x4500); // INIT, assert
    super::tsc::spin_us(10_000);
    for _ in 0..2 {
        send_icr(apic_id, 0x4600 | page as u32); // STARTUP
        let until = super::tsc::uptime_us() + 10_000;
        while super::tsc::uptime_us() < until && !arrived() {
            core::hint::spin_loop();
        }
        if arrived() {
            break;
        }
    }
}

pub fn bsp_id() -> u32 {
    *BSP_LAPIC_ID.get().expect("apic not initialised")
}

pub fn end_of_interrupt() {
    lapic_write(LAPIC_EOI, 0);
}


/// Idle CPUs other than the first slow their tick: the longest an idle CPU sleeps
/// between timer interrupts. Ticks on an idle CPU do nothing but look for work, and at
/// 1,000 a second on each of 8 CPUs they were half of a quiet Frigate node's interrupts,
/// each a VM exit. The first CPU keeps its tick: futex timeouts are checked there.
pub const IDLE_TICK_MAX_US: u64 = 10_000;

/// CPUs whose timer is one-shot for an idle sleep (bit per CPU).
static SLOW: AtomicU64 = AtomicU64::new(0);
/// When each CPU's one-shot is due (uptime us), while its bit is in `SLOW`.
static SLOW_DUE: [AtomicU64; crate::cpu::MAX_CPUS] = [const { AtomicU64::new(0) }; crate::cpu::MAX_CPUS];

/// Interrupts are off, on an idle CPU. Its next timer interrupt comes once, by `due`
/// (uptime us, `us` from `now`), instead of every tick; `resume_tick` (when it leaves idle)
/// undoes it. A one-shot still armed for no later than `due` is kept: an idle CPU woken
/// by an interrupt that gave it nothing to run sleeps again without touching the APIC
/// (each write is a VM exit).
pub fn sleep_tick(now: u64, us: u64) {
    let me = crate::cpu::current() as usize;
    let due = now + us;
    let armed = SLOW_DUE[me].load(Ordering::Relaxed);
    if SLOW.load(Ordering::Relaxed) & (1 << me) != 0 {
        if armed > now && armed <= due {
            return;
        }
    } else {
        SLOW.fetch_or(1 << me, Ordering::Relaxed);
        lapic_write(LAPIC_LVT_TIMER, VECTOR_TIMER as u32);
    }
    let per_tick = PER_TICK.load(Ordering::Relaxed) as u64;
    let count = (per_tick * us / (1_000_000 / TICK_HZ)).clamp(1, u32::MAX as u64) as u32;
    SLOW_DUE[me].store(due, Ordering::Relaxed);
    lapic_write(LAPIC_TIMER_INIT, count);
}

/// A CPU leaves idle: if the idle loop had slowed its tick, the periodic tick again (the
/// thread it runs needs its slices).
pub fn resume_tick() {
    let bit = 1 << crate::cpu::current();
    if SLOW.load(Ordering::Relaxed) & bit != 0 {
        SLOW.fetch_and(!bit, Ordering::Relaxed);
        lapic_write(LAPIC_LVT_TIMER, TIMER_PERIODIC | VECTOR_TIMER as u32);
        lapic_write(LAPIC_TIMER_INIT, PER_TICK.load(Ordering::Relaxed));
    }
}

pub fn on_timer_tick() {
    // A one-shot that fired is gone, whatever time `SLOW_DUE` says: the APIC's count runs
    // on its own clock, not the TSC's, and fires a little early or late. Kept as armed
    // after an early firing, the idle loop's next sleep found it "still due" and halted
    // with no timer at all: on VM 136 two CPUs slept 814 s with a timer of linuxd's
    // due on one of them (2026-12-21).
    SLOW_DUE[crate::cpu::current() as usize].store(0, Ordering::Relaxed);
    if crate::cpu::current() == 0 {
        TICKS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Timer interrupts delivered so far (diagnostic; uptime comes from the TSC).
#[allow(dead_code)]
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// Milliseconds since boot, from the TSC (ticks can be lost under virtualisation).
pub fn uptime_ms() -> u64 {
    super::tsc::uptime_ms()
}
