//! GDT and TSS. Kernel code/data, user data/code, and a TSS with a dedicated double-fault
//! stack and the ring-0 stack used on entry from ring 3 (`rsp0`, updated per thread). Each
//! CPU has its own GDT and TSS (same selectors); the bootstrap CPU's are static.

use alloc::boxed::Box;
use alloc::vec;
use spin::Lazy;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, FS, GS, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

/// Selector values the assembly entry paths rely on (checked in `init`).
pub const KERNEL_CS: u64 = 0x08;
pub const KERNEL_SS: u64 = 0x10;
pub const USER_SS: u64 = 0x18 | 3;
pub const USER_CS: u64 = 0x20 | 3;

const IST_STACK_SIZE: usize = 32 * 1024;
const BOOT_INT_STACK_SIZE: usize = 64 * 1024;

#[repr(align(16))]
struct Stack<const N: usize>([u8; N]);

static mut DOUBLE_FAULT_STACK: Stack<IST_STACK_SIZE> = Stack([0; IST_STACK_SIZE]);
static mut BOOT_INT_STACK: Stack<BOOT_INT_STACK_SIZE> = Stack([0; BOOT_INT_STACK_SIZE]);

#[derive(Clone, Copy)]
pub struct Selectors {
    pub kernel_code: SegmentSelector,
    pub kernel_data: SegmentSelector,
    pub user_data: SegmentSelector,
    pub user_code: SegmentSelector,
    pub tss: SegmentSelector,
}

static TSS: Lazy<TaskStateSegment> = Lazy::new(|| {
    let mut tss = TaskStateSegment::new();
    fn top<const N: usize>(s: *const Stack<N>) -> VirtAddr {
        VirtAddr::from_ptr(s) + N as u64
    }
    tss.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] =
        top(&raw const DOUBLE_FAULT_STACK);
    // rsp0: stack used when an interrupt arrives while in ring 3. The scheduler points
    // this at the current thread's kernel stack before any user code runs.
    tss.privilege_stack_table[0] = top(&raw const BOOT_INT_STACK);
    tss
});

static GDT: Lazy<(GlobalDescriptorTable, Selectors)> = Lazy::new(|| build(&TSS));

/// A GDT in the layout the entry paths expect, with `tss`.
fn build(tss: &'static TaskStateSegment) -> (GlobalDescriptorTable, Selectors) {
    let mut gdt = GlobalDescriptorTable::new();
    let kernel_code = gdt.append(Descriptor::kernel_code_segment());
    let kernel_data = gdt.append(Descriptor::kernel_data_segment());
    // Order matters for `syscall`/`sysret`: SS = CS + 8 for kernel, user data precedes
    // user code.
    let user_data = gdt.append(Descriptor::user_data_segment());
    let user_code = gdt.append(Descriptor::user_code_segment());
    let tss = gdt.append(Descriptor::tss_segment(tss));
    (
        gdt,
        Selectors {
            kernel_code,
            kernel_data,
            user_data,
            user_code,
            tss,
        },
    )
}

pub fn bsp_tss() -> *mut TaskStateSegment {
    &*TSS as *const TaskStateSegment as *mut TaskStateSegment
}

pub fn selectors() -> Selectors {
    GDT.1
}

pub fn init() {
    load(&GDT.0, &GDT.1);
}

/// An AP's own GDT and TSS, with its own double-fault and boot interrupt stacks. Returns
/// the TSS for the AP's per-CPU block (set up after this: loading the GDT clears GS).
pub fn init_ap() -> *mut TaskStateSegment {
    fn stack(size: usize) -> VirtAddr {
        let s: &'static mut [u8] = vec![0u8; size].leak();
        (VirtAddr::from_ptr(s.as_ptr()) + size as u64).align_down(16u64)
    }
    let mut tss = TaskStateSegment::new();
    tss.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] = stack(IST_STACK_SIZE);
    tss.privilege_stack_table[0] = stack(BOOT_INT_STACK_SIZE);
    let tss: &'static mut TaskStateSegment = Box::leak(Box::new(tss));
    let tss_ptr: *mut TaskStateSegment = tss;
    // SAFETY: the TSS lives for good; the GDT references it.
    let g: &'static (GlobalDescriptorTable, Selectors) = Box::leak(Box::new(build(unsafe { &*tss_ptr })));
    load(&g.0, &g.1);
    tss_ptr
}

fn load(gdt: &'static GlobalDescriptorTable, sel: &Selectors) {
    assert_eq!(sel.kernel_code.0 as u64, KERNEL_CS);
    assert_eq!(sel.kernel_data.0 as u64, KERNEL_SS);
    assert_eq!(sel.user_data.0 as u64, USER_SS);
    assert_eq!(sel.user_code.0 as u64, USER_CS);
    gdt.load();
    // SAFETY: selectors come from the GDT we just loaded.
    unsafe {
        CS::set_reg(sel.kernel_code);
        DS::set_reg(sel.kernel_data);
        ES::set_reg(sel.kernel_data);
        SS::set_reg(sel.kernel_data);
        FS::set_reg(SegmentSelector(0));
        GS::set_reg(SegmentSelector(0));
        load_tss(sel.tss);
    }
}


