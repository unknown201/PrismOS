//! GDT and TSS. Kernel code/data, user code/data, one TSS with dedicated stacks for
//! double faults and for the privilege-level switch on interrupts from ring 3.

use spin::Lazy;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;
pub const PAGE_FAULT_IST_INDEX: u16 = 1;

const IST_STACK_SIZE: usize = 32 * 1024;
const KERNEL_INT_STACK_SIZE: usize = 64 * 1024;

#[repr(align(16))]
struct Stack<const N: usize>([u8; N]);

static mut DOUBLE_FAULT_STACK: Stack<IST_STACK_SIZE> = Stack([0; IST_STACK_SIZE]);
static mut PAGE_FAULT_STACK: Stack<IST_STACK_SIZE> = Stack([0; IST_STACK_SIZE]);
static mut KERNEL_INT_STACK: Stack<KERNEL_INT_STACK_SIZE> = Stack([0; KERNEL_INT_STACK_SIZE]);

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
    tss.interrupt_stack_table[PAGE_FAULT_IST_INDEX as usize] = top(&raw const PAGE_FAULT_STACK);
    // rsp0: stack used when an interrupt arrives while in ring 3. The scheduler later
    // points this at the current thread's kernel stack.
    tss.privilege_stack_table[0] = top(&raw const KERNEL_INT_STACK);
    tss
});

pub static GDT: Lazy<(GlobalDescriptorTable, Selectors)> = Lazy::new(|| {
    let mut gdt = GlobalDescriptorTable::new();
    let kernel_code = gdt.append(Descriptor::kernel_code_segment());
    let kernel_data = gdt.append(Descriptor::kernel_data_segment());
    // Order matters for `sysret`: user data must directly precede user code (STAR expects
    // user CS = STAR[63:48] + 16 and SS = STAR[63:48] + 8).
    let user_data = gdt.append(Descriptor::user_data_segment());
    let user_code = gdt.append(Descriptor::user_code_segment());
    let tss = gdt.append(Descriptor::tss_segment(&TSS));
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
});

pub fn init() {
    let (gdt, sel) = &*GDT;
    gdt.load();
    // SAFETY: selectors come from the GDT we just loaded.
    unsafe {
        CS::set_reg(sel.kernel_code);
        DS::set_reg(sel.kernel_data);
        ES::set_reg(sel.kernel_data);
        SS::set_reg(sel.kernel_data);
        load_tss(sel.tss);
    }
}

/// Set the ring-0 stack used when entering the kernel from ring 3.
pub fn set_kernel_stack(top: VirtAddr) {
    // SAFETY: the TSS is only mutated here, with interrupts disabled by callers, and the
    // CPU reads rsp0 only on a privilege-level change.
    unsafe {
        let tss = &*TSS as *const TaskStateSegment as *mut TaskStateSegment;
        (*tss).privilege_stack_table[0] = top;
    }
}
