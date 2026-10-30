//! The PrismOS kernel/user ABI. Single source of truth for both sides (spec Section 3.2).
//!
//! Everything here is `#[repr(...)]` plain data or constants. No allocation, no std.

#![no_std]

use bitflags::bitflags;

/// Capability slot index in a process's capability table.
pub type CapSlot = u32;

/// Slot number meaning "no capability".
pub const CAP_NULL: CapSlot = 0;

/// Fixed virtual address of the current thread's IPC buffer page (one page per thread, the
/// kernel maps a different frame at this address for each thread of a process... no: each
/// thread's buffer is at `IPC_BUFFER_BASE + thread_index * PAGE_SIZE`). The thread learns its
/// own buffer address in `rdi` at start.
pub const IPC_BUFFER_BASE: u64 = 0x0000_7FFF_F000_0000;
pub const PAGE_SIZE: u64 = 4096;

/// Default user stack size handed to new threads by `prism-rt`.
pub const USER_STACK_SIZE: u64 = 256 * 1024;

/// Syscall numbers (`rax`).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syscall {
    // Debug / misc
    DebugLog = 0,
    Yield = 1,
    ThreadExit = 2,
    Uptime = 3,

    // Capabilities
    CapCopy = 10,
    CapMint = 11,
    CapDelete = 12,
    CapIdentify = 13,

    // Memory
    MemAlloc = 20, // (pool, frame_count, align_frames) -> Frame cap
    MemMap = 21,   // (process, frame, vaddr, rights, offset_frames, count)
    MemUnmap = 22, // (process, vaddr, count)
    MemFree = 23,  // (frame)

    // Processes and threads
    ProcCreate = 30, // (flags) -> Process cap
    ProcDestroy = 31,
    ThreadCreate = 32, // (process, entry, stack_top, arg, ipc_buf_frame) -> Thread cap
    ThreadStart = 33,
    ThreadSetPriority = 34,
    ProcSetSupervisor = 35, // (process, endpoint) for FOREIGN_ABI processes

    // IPC
    EpCreate = 40,
    Send = 41,
    Recv = 42,
    Call = 43,
    Reply = 44,
    ReplyRecv = 45,
    NtfCreate = 46,
    NtfSignal = 47,
    NtfWait = 48,
    NtfPoll = 49,

    // Devices
    IrqBind = 60, // (irq_control, irq, notification) -> Interrupt cap
    IrqAck = 61,
    IoPortIn = 62,  // (ioport, port, width) -> value
    IoPortOut = 63, // (ioport, port, width, value)
}

impl Syscall {
    pub fn from_u64(n: u64) -> Option<Self> {
        use Syscall::*;
        Some(match n {
            0 => DebugLog,
            1 => Yield,
            2 => ThreadExit,
            3 => Uptime,
            10 => CapCopy,
            11 => CapMint,
            12 => CapDelete,
            13 => CapIdentify,
            20 => MemAlloc,
            21 => MemMap,
            22 => MemUnmap,
            23 => MemFree,
            30 => ProcCreate,
            31 => ProcDestroy,
            32 => ThreadCreate,
            33 => ThreadStart,
            34 => ThreadSetPriority,
            35 => ProcSetSupervisor,
            40 => EpCreate,
            41 => Send,
            42 => Recv,
            43 => Call,
            44 => Reply,
            45 => ReplyRecv,
            46 => NtfCreate,
            47 => NtfSignal,
            48 => NtfWait,
            49 => NtfPoll,
            60 => IrqBind,
            61 => IrqAck,
            62 => IoPortIn,
            63 => IoPortOut,
            _ => return None,
        })
    }
}

/// Error codes. Returned as negative `i64` in `rax`.
#[repr(i64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSyscall = -1,
    InvalidCap = -2,
    WrongObjectType = -3,
    NoRights = -4,
    InvalidArgument = -5,
    OutOfMemory = -6,
    OutOfSlots = -7,
    AlreadyMapped = -8,
    NotMapped = -9,
    WouldBlock = -10,
    Interrupted = -11,
    NotFound = -12,
    Busy = -13,
    Fault = -14,
}

impl Error {
    pub fn from_i64(v: i64) -> Option<Self> {
        use Error::*;
        Some(match v {
            -1 => InvalidSyscall,
            -2 => InvalidCap,
            -3 => WrongObjectType,
            -4 => NoRights,
            -5 => InvalidArgument,
            -6 => OutOfMemory,
            -7 => OutOfSlots,
            -8 => AlreadyMapped,
            -9 => NotMapped,
            -10 => WouldBlock,
            -11 => Interrupted,
            -12 => NotFound,
            -13 => Busy,
            -14 => Fault,
            _ => return None,
        })
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// Decode a raw `rax` into a result.
#[inline]
pub fn decode(raw: i64) -> Result<u64> {
    if raw < 0 {
        Err(Error::from_i64(raw).unwrap_or(Error::Fault))
    } else {
        Ok(raw as u64)
    }
}

bitflags! {
    /// Capability rights (spec Section 3.1).
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Rights: u32 {
        const READ    = 1 << 0;
        const WRITE   = 1 << 1;
        const EXEC    = 1 << 2;
        const MAP     = 1 << 3;
        const SEND    = 1 << 4;
        const RECV    = 1 << 5;
        const GRANT   = 1 << 6;
        const CONTROL = 1 << 7;
        const DERIVE  = 1 << 8;
        const ALL     = 0x1FF;
    }
}

bitflags! {
    /// Flags for `ProcCreate`.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProcFlags: u64 {
        /// Syscalls from this process are delivered to its supervisor endpoint instead of
        /// being interpreted (spec Section 4.2).
        const FOREIGN_ABI = 1 << 0;
    }
}

/// Kernel object kinds, as reported by `CapIdentify`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    Null = 0,
    Process = 1,
    Thread = 2,
    MemoryPool = 3,
    Frame = 4,
    DeviceMemory = 5,
    IoPort = 6,
    Endpoint = 7,
    Notification = 8,
    Interrupt = 9,
    IrqControl = 10,
    VCpu = 11,
}

/// IPC buffer layout. One page per thread.
pub const IPC_DATA_WORDS: usize = 60;
pub const IPC_CAP_SLOTS: usize = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct IpcBuffer {
    /// Message label (protocol-defined, e.g. method number).
    pub label: u64,
    /// Number of valid data words.
    pub len: u32,
    /// Number of capability slots in `caps` to transfer (send) or that were received.
    pub cap_count: u32,
    /// Sender badge, filled by the kernel on receive.
    pub badge: u64,
    pub data: [u64; IPC_DATA_WORDS],
    /// Capability slots: on send, slots in the sender's table to transfer; on receive,
    /// slots in the receiver's table where the kernel placed them.
    pub caps: [CapSlot; IPC_CAP_SLOTS],
}

/// Well-known capability slots in the root process (`init`), filled by the kernel at boot.
pub mod root_slots {
    use super::CapSlot;
    pub const SELF_PROCESS: CapSlot = 1;
    pub const MEMORY_POOL: CapSlot = 2;
    pub const IRQ_CONTROL: CapSlot = 3;
    pub const IO_PORTS: CapSlot = 4;
    pub const FRAMEBUFFER: CapSlot = 5;
    pub const RAMDISK: CapSlot = 6;
    pub const LAPIC_MMIO: CapSlot = 7;
    /// First free slot after the kernel's hand-off.
    pub const FIRST_FREE: CapSlot = 16;
}

/// Boot information passed to `init` in a page mapped at `INIT_INFO_ADDR`.
pub const INIT_INFO_ADDR: u64 = 0x0000_7FFF_E000_0000;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct InitInfo {
    pub magic: u64,
    pub framebuffer: FramebufferInfo,
    pub ramdisk_len: u64,
    pub ramdisk_frames: u64,
    pub memory_pool_frames: u64,
}

pub const INIT_INFO_MAGIC: u64 = 0x5052_4953_4D4F_5301; // "PRISMOS\x01"

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FramebufferInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub bytes_per_pixel: u32,
    /// 0 = none, 1 = RGB, 2 = BGR, 3 = gray
    pub format: u32,
    pub frames: u32,
}
