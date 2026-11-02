//! The PrismOS kernel/user ABI. Single source of truth for both sides (spec Section 3.2).
//!
//! Everything here is `#[repr(...)]` plain data or constants. No allocation, no std.

#![no_std]

use bitflags::bitflags;

/// Capability slot index in a process's capability table.
pub type CapSlot = u32;

/// Slot number meaning "no capability" / "any free slot" depending on context.
pub const CAP_NULL: CapSlot = 0;

pub const PAGE_SIZE: u64 = 4096;

/// Each thread's IPC buffer page is mapped at `IPC_BUFFER_BASE + index * PAGE_SIZE` in its
/// process. The kernel also points the thread's FS base at the page, so `fs:[0]` always
/// yields the current thread's `ThreadBlock` address.
pub const IPC_BUFFER_BASE: u64 = 0x0000_7FFF_F000_0000;
pub const MAX_THREADS_PER_PROCESS: u64 = 256;

/// Every process finds a read-only `ProgramInfo` page here: the kernel maps it for the
/// root process, `init` maps one for each service it spawns.
pub const PROGRAM_INFO_ADDR: u64 = 0x0000_7FFF_E000_0000;
/// Initial stack (top) for the first thread of a process started by the kernel or `init`.
pub const INIT_STACK_TOP: u64 = 0x0000_7FFF_D000_0000;
pub const INIT_STACK_SIZE: u64 = 256 * 1024;

/// Default user stack size handed to new threads by `prism-rt`.
pub const USER_STACK_SIZE: u64 = 256 * 1024;

/// Syscall numbers (`rax`). Arguments in rdi, rsi, rdx, r10, r8, r9. Result in rax
/// (negative = `Error`), second result in rdx.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syscall {
    // Debug / misc
    /// (ptr, len): write bytes to the kernel debug log.
    DebugLog = 0,
    Yield = 1,
    ThreadExit = 2,
    /// -> uptime in milliseconds
    Uptime = 3,
    /// (notification, ms, bits): one-shot timer that signals `bits` after `ms`
    TimerSet = 4,
    /// -> uptime in microseconds
    UptimeUs = 5,
    /// -> idle CPU time in microseconds; rdx = runnable threads waiting (run-queue depth)
    SysInfo = 6,

    // Capabilities. `target` is a Process cap (or CAP_NULL for the caller's own table).
    /// (target, src_slot, dst_slot | 0 = any, rights_mask) -> dst_slot
    CapCopy = 10,
    /// (target, src_slot, dst_slot | 0 = any, rights_mask, badge) -> dst_slot
    CapMint = 11,
    /// (slot)
    CapDelete = 12,
    /// (slot) -> kind | rights << 8
    CapIdentify = 13,

    // Memory
    /// (pool, frame_count, align_frames) -> Frame cap slot
    MemAlloc = 20,
    /// (process | 0 = self, frame, vaddr, rights, offset_frames, count)
    MemMap = 21,
    /// (process | 0 = self, vaddr, count)
    MemUnmap = 22,
    /// (frame) -> (phys, frames) for DeviceMemory/Frame introspection
    MemInfo = 23,
    /// (pool) -> remaining frames
    PoolInfo = 24,

    // Processes and threads
    /// (flags) -> Process cap
    ProcCreate = 30,
    ProcDestroy = 31,
    /// (process | 0 = self, entry, stack_top, arg, ipc_frame) -> Thread cap
    ThreadCreate = 32,
    /// (thread)
    ThreadStart = 33,
    /// (thread, priority)
    ThreadSetPriority = 34,
    /// (process, endpoint) for FOREIGN_ABI processes
    ProcSetSupervisor = 35,
    /// (process | 0 = self, ptr, len): name used in kernel diagnostics
    ProcSetName = 36,
    /// (process, notification, bits): signalled when the process's last thread dies
    ProcSetExitNotification = 37,
    /// (process) -> live threads; rdx = mapped pages
    ProcGetInfo = 38,
    /// (process) -> CPU time in microseconds; rdx = IPC operations performed
    ProcGetStats = 39,
    /// (process): make every Frozen or Suspended thread runnable (blocked ones see Interrupted)
    ProcResume = 66,
    /// (process): stop all threads at their current syscall/trap boundary
    ProcFreeze = 67,
    /// (process, buf, len) -> bytes needed; len 0 only measures. Process must be frozen.
    ProcExport = 68,
    /// (process, buf, len, reserved_slot_mask) -> threads created (suspended)
    ProcImport = 69,
    /// (irq_control): reset the machine. Never returns.
    Reboot = 70,
    /// Finish a parked foreign syscall: a = thread cap; the caller's IPC buffer is the
    /// reply (same labels as a supervisor reply).
    ForeignResume = 71,
    /// (thread): make a running foreign thread call its supervisor with an `INTERRUPT`
    /// message at its next return to user mode (signal delivery to a thread that is not
    /// in a syscall). The flag is cleared by any supervisor reply.
    ForeignInterrupt = 72,

    // IPC
    /// () -> Endpoint cap
    EpCreate = 40,
    /// (endpoint): message in the IPC buffer
    Send = 41,
    /// (endpoint): blocks; message lands in the IPC buffer
    Recv = 42,
    /// (endpoint): send, then block for the reply
    Call = 43,
    /// (): reply to the last caller received
    Reply = 44,
    /// (endpoint): reply, then recv
    ReplyRecv = 45,
    /// () -> Notification cap
    NtfCreate = 46,
    /// (notification, bits): OR bits into the word, wake a waiter
    NtfSignal = 47,
    /// (notification) -> word (blocks until non-zero, then clears)
    NtfWait = 48,
    /// (notification) -> word (never blocks, clears)
    NtfPoll = 49,

    // Devices
    /// (irq_control, gsi, notification, bits) -> Interrupt cap
    IrqBind = 60,
    /// (interrupt)
    IrqAck = 61,
    /// (ioport, port, width_bytes) -> value
    IoPortIn = 62,
    /// (ioport, port, width_bytes, value)
    IoPortOut = 63,
    /// (irq_control, phys, frames) -> DeviceMemory cap (MMIO regions such as PCI BARs)
    DevMemCreate = 64,
    /// (irq_control, notification, bits) -> Interrupt cap; rdx = (msi_addr << 32) | msi_data
    IrqBindMsi = 65,
}

impl Syscall {
    pub fn from_u64(n: u64) -> Option<Self> {
        use Syscall::*;
        Some(match n {
            0 => DebugLog,
            1 => Yield,
            2 => ThreadExit,
            3 => Uptime,
            4 => TimerSet,
            5 => UptimeUs,
            6 => SysInfo,
            10 => CapCopy,
            11 => CapMint,
            12 => CapDelete,
            13 => CapIdentify,
            20 => MemAlloc,
            21 => MemMap,
            22 => MemUnmap,
            23 => MemInfo,
            24 => PoolInfo,
            30 => ProcCreate,
            31 => ProcDestroy,
            32 => ThreadCreate,
            33 => ThreadStart,
            34 => ThreadSetPriority,
            35 => ProcSetSupervisor,
            36 => ProcSetName,
            37 => ProcSetExitNotification,
            38 => ProcGetInfo,
            39 => ProcGetStats,
            66 => ProcResume,
            67 => ProcFreeze,
            68 => ProcExport,
            69 => ProcImport,
            70 => Reboot,
            71 => ForeignResume,
            72 => ForeignInterrupt,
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
            64 => DevMemCreate,
            65 => IrqBindMsi,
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
    Unsupported = -15,
    /// The process holds device or foreign capabilities and cannot be migrated.
    NotMovable = -16,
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
            -15 => Unsupported,
            -16 => NotMovable,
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
        const RW      = Self::READ.bits() | Self::WRITE.bits();
        const RWX     = Self::RW.bits() | Self::EXEC.bits();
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

impl ObjectKind {
    pub fn from_u32(v: u32) -> Self {
        use ObjectKind::*;
        match v {
            1 => Process,
            2 => Thread,
            3 => MemoryPool,
            4 => Frame,
            5 => DeviceMemory,
            6 => IoPort,
            7 => Endpoint,
            8 => Notification,
            9 => Interrupt,
            10 => IrqControl,
            11 => VCpu,
            _ => Null,
        }
    }
}

/// Thread priorities: 0 (idle) .. 15 (highest). Default for new threads is 8.
pub const PRIORITY_MAX: u64 = 15;
pub const PRIORITY_DEFAULT: u64 = 8;

/// IPC buffer layout. One page per thread, starting with the thread block.
pub const IPC_DATA_WORDS: usize = 120;
pub const IPC_CAP_SLOTS: usize = 4;
/// Bytes that fit in `data` when a message carries raw bytes.
pub const IPC_DATA_BYTES: usize = IPC_DATA_WORDS * 8;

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

impl IpcBuffer {
    pub const fn empty() -> Self {
        IpcBuffer {
            label: 0,
            len: 0,
            cap_count: 0,
            badge: 0,
            data: [0; IPC_DATA_WORDS],
            caps: [0; IPC_CAP_SLOTS],
        }
    }

    /// View the data words as bytes.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: data is a plain u64 array; viewing it as bytes is always valid.
        unsafe { core::slice::from_raw_parts(self.data.as_ptr() as *const u8, IPC_DATA_BYTES) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above.
        unsafe {
            core::slice::from_raw_parts_mut(self.data.as_mut_ptr() as *mut u8, IPC_DATA_BYTES)
        }
    }
}

/// Lives at the start of every thread's IPC page. `fs:[0]` reads `self_addr`.
#[repr(C)]
pub struct ThreadBlock {
    pub self_addr: u64,
    pub thread_index: u64,
    pub _reserved: [u64; 6],
    pub ipc: IpcBuffer,
}

/// Well-known capability slots. The kernel fills the root process's table with these;
/// `init` uses the same layout for the services it spawns, so every program can rely on
/// `SELF_PROCESS` and `MEMORY_POOL` and look at `ARG0..` for what it was handed.
pub mod slots {
    use super::CapSlot;
    pub const SELF_PROCESS: CapSlot = 1;
    pub const MEMORY_POOL: CapSlot = 2;
    pub const IRQ_CONTROL: CapSlot = 3;
    pub const IO_PORTS: CapSlot = 4;
    pub const FRAMEBUFFER: CapSlot = 5;
    pub const RAMDISK: CapSlot = 6;
    pub const ARG0: CapSlot = 8;
    pub const ARG1: CapSlot = 9;
    pub const ARG2: CapSlot = 10;
    pub const ARG3: CapSlot = 11;
    pub const ARG4: CapSlot = 12;
    pub const ARG5: CapSlot = 13;
    pub const ARG6: CapSlot = 14;
    pub const ARG7: CapSlot = 15;
    /// First slot programs may use freely.
    pub const FIRST_FREE: CapSlot = 16;
}

pub const PROGRAM_INFO_MAGIC: u64 = 0x5052_4953_4D4F_5301; // "PRISMOS"

/// Read-only page mapped at `PROGRAM_INFO_ADDR` in every process.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProgramInfo {
    pub magic: u64,
    pub framebuffer: FramebufferInfo,
    /// Ramdisk size in bytes (root process only; 0 otherwise).
    pub ramdisk_len: u64,
    pub ramdisk_frames: u64,
    pub memory_pool_frames: u64,
    /// Command line handed to the program by `procd` (NUL-padded).
    pub args_len: u32,
    pub args: [u8; 128],
    /// Name of the node this process runs on (NUL-padded).
    pub node_len: u32,
    pub node: [u8; 32],
}

impl ProgramInfo {
    pub fn args(&self) -> &str {
        core::str::from_utf8(&self.args[..(self.args_len as usize).min(128)]).unwrap_or("")
    }
    pub fn node(&self) -> &str {
        core::str::from_utf8(&self.node[..(self.node_len as usize).min(32)]).unwrap_or("")
    }
}

impl ProgramInfo {
    /// The current process's info page.
    pub fn current() -> &'static ProgramInfo {
        // SAFETY: the page is always mapped read-only at this address by whoever created
        // the process; the magic is checked by callers.
        unsafe { &*(PROGRAM_INFO_ADDR as *const ProgramInfo) }
    }
}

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

/// Network service protocol (`netd`).
pub mod net {
    /// UDP port used by the fabric (HELLO, PING/PONG, requests).
    pub const FABRIC_PORT: u16 = 7700;
    /// Reply: [mac (u64, low 48 bits), ipv4 (u32), prefix_len, gateway (u32), link_up]
    pub const INFO: u64 = 1;
    /// Request: data[0] = dst ipv4, data[1] = dst port, bytes from data[2]. Reply label =
    /// 0 ok, 1 buffer full, 2 no address yet.
    pub const UDP_SEND: u64 = 2;
    /// Reply: data[0] = src ipv4, data[1] = src port, bytes from data[2] (0 bytes = none).
    pub const UDP_RECV: u64 = 3;
    /// Request carries one Notification cap (SEND) and data[0] = bits; netd signals it
    /// whenever a datagram is queued. Only one subscriber is kept (the fabric).
    pub const SUBSCRIBE: u64 = 4;
    /// Maximum payload bytes per datagram through IPC.
    pub const MAX_BYTES: usize = (super::IPC_DATA_WORDS - 3) * 8;

    // TCP client sockets (Milestone 3).
    /// Request: data[0] = ipv4, data[1] = port. Reply label 0: data[0] = handle.
    pub const TCP_CONNECT: u64 = 10;
    /// Request: data[0] = handle, bytes from data[1]. Reply label 0: data[0] = bytes queued
    /// (less than sent when the window is full; 0 = try again after a notification).
    pub const TCP_SEND: u64 = 11;
    /// Request: data[0] = handle. Reply label 0: data[0] = state (0 open, 1 finished:
    /// no more data will arrive), bytes from data[1].
    pub const TCP_RECV: u64 = 12;
    /// Request: data[0] = handle.
    pub const TCP_CLOSE: u64 = 13;
    /// Request: data[0] = handle, data[1] = bits, one Notification cap (SEND). Signalled
    /// when data can be received, data can be sent, or the connection changes state.
    pub const TCP_SUBSCRIBE: u64 = 14;
    pub const TCP_OPEN: u64 = 0;
    pub const TCP_FINISHED: u64 = 1;

    // TCP server sockets (Milestone 4).
    /// Request: data[0] = port, data[1] = backlog (1..=8). Reply label 0: data[0] = listener
    /// handle. Label 1: port in use or no address yet.
    pub const TCP_LISTEN: u64 = 15;
    /// Request: data[0] = listener handle. Reply label 0: data[0] = connection handle,
    /// data[1] = remote ipv4, data[2] = remote port; label 2: nothing to accept yet.
    pub const TCP_ACCEPT: u64 = 16;
    /// Request: data[0] = handle. Reply label 0: data[0] = readiness bits (READY_*),
    /// data[1] = local ipv4, data[2] = local port, data[3] = remote ipv4, data[4] = remote
    /// port, data[5] = bytes waiting to be received.
    pub const TCP_INFO: u64 = 17;
    /// Request: data[0] = handle. Graceful close (FIN); the handle stays until TCP_CLOSE.
    pub const TCP_SHUTDOWN: u64 = 18;
    pub const READY_RECV: u64 = 1; // data waiting, or a connection to accept
    pub const READY_SEND: u64 = 2;
    pub const READY_OPEN: u64 = 4;
    pub const READY_FINISHED: u64 = 8; // the peer closed its side
    pub const READY_ERROR: u64 = 16; // reset or aborted
    /// Bulk receive: data[0] = handle, data[1] = max bytes, data[2] = byte offset into the
    /// frame, cap[0] = a Frame to fill. Reply label 0: data[0] = state (TCP_*), data[1] =
    /// bytes written. netd drops its copy of the cap.
    pub const TCP_RECV_FRAME: u64 = 19;
    /// Bulk send: data[0] = handle, data[1] = bytes, data[2] = byte offset into the frame,
    /// cap[0] = a Frame holding them. Reply label 0: data[0] = bytes queued (0 = the window
    /// is full, try again after a notification). netd drops its copy of the cap.
    pub const TCP_SEND_FRAME: u64 = 20;
}

/// Foreign-ABI supervision (spec Section 4.2). A process created with
/// `ProcFlags::FOREIGN_ABI` never has its syscalls interpreted: the kernel turns each one
/// into a `call` on the process's supervisor endpoint, with the thread's registers in the
/// IPC buffer, and resumes the thread with what the supervisor replies.
pub mod foreign {
    /// Message label from the kernel: a syscall. Badge = (pid << 16) | thread index.
    pub const SYSCALL: u64 = 1;
    /// Message label from the kernel: a fault (page fault etc.) the thread cannot continue
    /// from. data = registers as below, then FAULT_* words.
    pub const FAULT: u64 = 2;
    /// Message label from the kernel: the thread was interrupted on its way back to user
    /// mode after `ForeignInterrupt`; data = registers. Reply with `REPLY_REGISTERS`
    /// (unchanged registers to continue, or a signal frame), `REPLY_PARK` or `REPLY_KILL`.
    pub const INTERRUPT: u64 = 3;
    /// Register words in a syscall/fault message, in this order.
    pub const R_RAX: usize = 0;
    pub const R_RDI: usize = 1;
    pub const R_RSI: usize = 2;
    pub const R_RDX: usize = 3;
    pub const R_R10: usize = 4;
    pub const R_R8: usize = 5;
    pub const R_R9: usize = 6;
    pub const R_RIP: usize = 7;
    pub const R_RSP: usize = 8;
    pub const R_RBP: usize = 9;
    pub const R_RBX: usize = 10;
    pub const R_R12: usize = 11;
    pub const R_R13: usize = 12;
    pub const R_R14: usize = 13;
    pub const R_R15: usize = 14;
    pub const R_FS_BASE: usize = 15;
    /// rcx and r11 are clobbered by `syscall` itself, but a signal handler entered from an
    /// interrupt must find them intact, so they travel too.
    pub const R_RCX: usize = 16;
    pub const R_R11: usize = 17;
    pub const R_COUNT: usize = 18;
    /// Fault words after the registers: vector, error code, address.
    pub const FAULT_VECTOR: usize = 18;
    pub const FAULT_CODE: usize = 19;
    pub const FAULT_ADDR: usize = 20;

    /// Reply label: resume with data[0] in rax (and data[1] in rdx).
    pub const REPLY_RETURN: u64 = 1;
    /// Reply label: resume with all R_* words loaded into the thread's registers.
    pub const REPLY_REGISTERS: u64 = 2;
    /// Reply label: terminate the thread (exit/exit_group).
    pub const REPLY_KILL: u64 = 3;
    /// Reply label: leave the thread blocked; the supervisor finishes the syscall later
    /// with `Syscall::ForeignResume` on the thread capability (blocking syscalls).
    pub const REPLY_PARK: u64 = 4;
}

/// `linuxd` protocol (spec Section 4.2). Labels sit above the kernel's `foreign` labels.
pub mod linux {
    /// Start a Linux program in a prepared `FOREIGN_ABI` process whose supervisor is
    /// `linuxd`. caps = [process, console, ELF frame, rootfs tar frame (optional)];
    /// data[0] = ELF bytes, data[1] = rootfs bytes, data[2] = priority, data[3] = trace;
    /// bytes from data[4] = `argc\0arg0\0arg1\0...env0\0env1\0`. Reply label 0: data[0] =
    /// Linux pid; label 1: bytes = error text.
    pub const EXEC: u64 = 0x100;
    /// Reply: bytes = one line per Linux process.
    pub const LIST: u64 = 0x101;
}

/// Supervisor protocol (`init`): restart core services in place (spec Section 5.6).
pub mod svc {
    /// Request: bytes = service name, one Frame cap holding the new binary, data[0] = len.
    /// init kills the running instance and starts the new binary with the same
    /// capabilities; if it dies within ROLLBACK_MS, the previous binary is restarted.
    /// Reply label 0 bytes = report; label 1 bytes = error.
    pub const RESTART: u64 = 1;
    /// Reply bytes: one line per service `name state generation`.
    pub const LIST: u64 = 2;
    /// Reboot this node (after a kernel update). No reply.
    pub const REBOOT: u64 = 3;
    pub const ROLLBACK_MS: u64 = 5000;
}

/// Block service protocol (`blkd`): the PrismOS partitions of the boot disk. LBAs are
/// relative to the partition. A capability minted with a [`badge`] reaches only the
/// partitions named in it (`casd` holds meta + data, `pkgd` the ESP); an unbadged one (init)
/// reaches all.
pub mod blk {
    /// Reply: data[0] = metadata partition sectors (0 = none), data[1] = disk capacity in
    /// sectors, data[2] = ESP sectors, data[3] = data partition sectors.
    pub const INFO: u64 = 1;
    /// Request: data[0] = lba, data[1] = partition (PART_*).
    /// Reply label 0: 512 bytes from data[0].
    pub const READ: u64 = 2;
    /// Request: data[0] = lba, data[1] = partition, 512 bytes from data[2]. Reply 0 ok.
    pub const WRITE: u64 = 3;
    /// Bulk write: data[0] = lba, data[1] = partition, data[2] = sectors (at most
    /// MAX_FRAME_SECTORS), cap[0] = a Frame holding them from offset 0. Reply 0 ok. blkd
    /// drops its copy of the cap.
    pub const WRITE_FRAME: u64 = 4;
    /// Bulk read: data[0] = lba, data[1] = partition, data[2] = sectors (at most
    /// MAX_FRAME_SECTORS), data[3] = byte offset into the frame, cap[0] = a Frame to fill.
    /// Reply 0 ok. blkd drops its copy of the cap.
    pub const READ_FRAME: u64 = 5;
    /// Everything written before is on stable storage when the reply comes (virtio-blk
    /// FLUSH when the device offers it). Reply 0 ok.
    pub const FLUSH: u64 = 6;
    /// 1 MiB per request.
    pub const MAX_FRAME_SECTORS: usize = 2048;
    pub const SECTOR: usize = 512;
    /// The CasFS metadata partition (`prism-meta`, `casd`).
    pub const PART_META: u64 = 0;
    /// The EFI system partition, for kernel updates (`pkgd` only).
    pub const PART_ESP: u64 = 1;
    /// The CasFS chunk partition (`prism-data`, `casd`).
    pub const PART_DATA: u64 = 2;
    /// Badge bit marking a partition-restricted capability; bit `p` allows partition `p`.
    pub const BADGE_PARTS: u64 = 1 << 63;

    /// The badge for a capability that reaches exactly `parts`.
    pub const fn badge(parts: &[u64]) -> u64 {
        let mut b = BADGE_PARTS;
        let mut i = 0;
        while i < parts.len() {
            b |= 1 << parts[i];
            i += 1;
        }
        b
    }

    /// Whether a request with `badge` may touch partition `part`.
    pub const fn allows(badge: u64, part: u64) -> bool {
        badge & BADGE_PARTS == 0 || (part < 8 && badge & (1 << part) != 0)
    }
}

/// Shared file system protocol (served by `casd` over the CasFS pool, spec Section 5.7 and
/// the CasFS proposal): the alias tree of the node's store as a path-based file system,
/// used by Prism programs (`fs` command) and mounted in Linux processes. Inode numbers are
/// node ids for files and [`FOLDER_INO`] | folder id for directories. Error replies carry the errno as the label
/// (2 ENOENT, 5 EIO, 17 EEXIST, 20 ENOTDIR, 21 EISDIR, 22 EINVAL, 28 ENOSPC, 39 ENOTEMPTY)
/// and the message as bytes. Paths are absolute within the file system.
pub mod fs {
    /// Request: bytes = path. Reply: data[0] = kind (KIND_*), data[1] = size, data[2] = inode,
    /// data[3] = mtime (seconds).
    pub const STAT: u64 = 1;
    /// Request: data[0] = flags (OPEN_*), bytes = path. Reply: data[0] = inode, data[1] = size.
    pub const OPEN: u64 = 2;
    /// Request: data[0] = inode, data[1] = offset, data[2] = max bytes. Reply: bytes from data[0].
    pub const READ: u64 = 3;
    /// Request: data[0] = inode, data[1] = offset (u64::MAX = append), bytes from data[2].
    /// Reply: data[0] = bytes written, data[1] = new size.
    pub const WRITE: u64 = 4;
    /// Request: data[0] = inode, data[1] = new size.
    pub const TRUNCATE: u64 = 5;
    /// Request: bytes = path.
    pub const MKDIR: u64 = 6;
    /// Request: data[0] = 1 to remove a directory, bytes = path.
    pub const UNLINK: u64 = 7;
    /// Request: bytes = `from\0to`.
    pub const RENAME: u64 = 8;
    /// Request: data[0] = first entry index, bytes = path. Reply: data[0] = entries in this
    /// reply, data[1] = total entries; bytes from data[2] = `kind size name\0` per entry
    /// (kind `f` or `d`).
    pub const READDIR: u64 = 9;
    /// Reply: data[0] = total blocks, data[1] = free blocks, data[2] = block size,
    /// data[3] = inodes in use, data[4] = inodes total.
    pub const INFO: u64 = 10;
    /// Request: data[0] = inode. Reply as STAT.
    pub const FSTAT: u64 = 11;
    /// Bulk write: request data[0] = inode, data[1] = offset (u64::MAX = append), data[2] =
    /// bytes, cap[0] = a Frame holding them. Reply as WRITE. fsd drops its copy of the cap.
    pub const WRITE_FRAME: u64 = 12;
    /// Bulk read: request data[0] = inode, data[1] = offset, data[2] = bytes, data[3] = byte
    /// offset into the frame, cap[0] = a Frame to fill. Reply label 0: data[0] = bytes read
    /// (short at the end of the file). Whole blocks go from the disk straight into the frame.
    pub const READ_FRAME: u64 = 13;
    /// Hard link: bytes = `existing\0new` (files only). The file then has two names and is
    /// freed when the last one goes.
    pub const LINK: u64 = 14;
    pub const KIND_FILE: u64 = 1;
    pub const KIND_DIR: u64 = 2;
    pub const OPEN_CREATE: u64 = 1;
    pub const OPEN_TRUNC: u64 = 2;
    pub const OPEN_EXCL: u64 = 4;
    /// Inode numbers of directories carry this bit.
    pub const FOLDER_INO: u64 = 1 << 62;
    /// `casd`'s own timer thread: run the commit heuristic. Reply data[0] = milliseconds
    /// until the next check (u64::MAX = nothing dirty).
    pub const TICK: u64 = 0x7f00;
    /// Largest payload per READ/WRITE (three header words).
    pub const MAX_BYTES: usize = (super::IPC_DATA_WORDS - 3) * 8;
}

/// GPU service protocol (`gpud`, Milestone 5): the node's NVIDIA card.
pub mod gpu {
    /// Reply label 0: data[0] BOOT_0, [1] chipset, [2] VRAM bytes, [3] usable MiB (GFW),
    /// [4] GFW boot progress (0xff = done), [5..=10] BAR0/1/3 base and size, [11] BOOT_42;
    /// bytes from data[12] = a text line (chip, PCI address, VBIOS version). Label 1: bytes =
    /// why there is no GPU.
    pub const INFO: u64 = 1;
    /// Request: data[0] = BAR0 offset. Reply: data[0] = the 32-bit register.
    pub const READ: u64 = 2;
    /// Request: data[0] = BAR0 offset, data[1] = value. Reply: data[0] = the register after.
    pub const WRITE: u64 = 3;
    /// Request: data[0] = byte offset into the text. Reply: data[0] = total length, bytes
    /// from data[1] = a slice of the VBIOS summary text.
    pub const BIOS: u64 = 4;
    /// Same paging as BIOS: the GSP firmware set as parsed (FWSEC from the VBIOS, booter,
    /// bootloader and GSP-RM from the ramdisk).
    pub const FIRMWARE: u64 = 5;
    /// Boot GSP-RM on the card (stage G2) the first time it is asked; same paging as BIOS:
    /// the text is the boot report (layout, FWSEC-FRTS, booter, RPC progress, and what the
    /// firmware says the card is). One attempt per `gpud` lifetime.
    pub const BOOT: u64 = 6;
    /// Stage G3: RM client, VA space, GR context and a `TURING_COMPUTE_A` channel, then a
    /// semaphore round trip; boots GSP-RM first if needed. Same paging; one attempt.
    pub const CHANNEL: u64 = 7;
    /// Stage G4: launch the kernels of `cuda/hello.cubin` on the compute channel (booting
    /// and bringing the channel up first if needed) and check the results. Same paging; a
    /// request at offset 0 runs again, later offsets page the last report.
    pub const RUN: u64 = 8;
    /// Render an image on the card. Request: data[0] = scene (SCENE_*), data[1] = width,
    /// data[2] = height, data[3] = scene parameter (frame number, or the largest triangle
    /// count). Reply label 0: a Frame cap holding the pixels (BGRX, rows bottom-up: a 32-bit
    /// BMP pixel array), data[0] = bytes, data[1] = width, data[2] = height, bytes from
    /// data[3] = the report (timings). Label 1: bytes = error.
    pub const RENDER: u64 = 9;
    pub const SCENE_RAYTRACE: u64 = 0;
    pub const SCENE_TRIANGLES: u64 = 1;
    /// Client protocol (stage G5): the GPU for a user program.
    /// Request: data[0] = bytes. Reply label 0: data[0] = GPU virtual address of that much
    /// VRAM (mapped in the compute channel's VA space, 4 KiB aligned).
    pub const MEM_ALLOC: u64 = 10;
    /// Request: cap[0] = a Frame. Reply: data[0] = the GPU VA the frame is mapped at, data[1]
    /// = bytes. The frame stays mapped (and alive) as long as gpud runs; kernels read and
    /// write it directly and so does the client.
    pub const MEM_MAP: u64 = 11;
    /// Request: data[0] = destination GPU VA, data[1] = bytes, data[2] = byte offset into
    /// the frame, cap[0] = a Frame holding them. The copy engine moves them into VRAM.
    /// Reply: data[0] = microseconds.
    pub const MEM_UPLOAD: u64 = 12;
    /// Request: data[0] = source GPU VA, data[1] = bytes, cap[0] = a Frame to fill.
    pub const MEM_DOWNLOAD: u64 = 13;
    /// Request: bytes = `<cubin>:<function>` (the cubin from the ramdisk's `cuda/`). Reply:
    /// data[0] = kernel index for LAUNCH_LIST, data[1] = registers.
    pub const KERNEL_LOAD: u64 = 14;
    /// Request: data[0] = launches, cap[0] = a Frame holding LAUNCH_ENTRY bytes per launch:
    /// u32 kernel, u32 grid[3], u32 block[3], u32 parameter count, then u64 per parameter
    /// (the low bytes are the parameter's value). The launches run in order, each waiting
    /// for the one before. Reply: data[0] = microseconds for the whole list.
    pub const LAUNCH_LIST: u64 = 15;
    pub const LAUNCH_ENTRY: usize = 128;
    pub const LAUNCH_MAX_PARAMS: usize = 12;
    pub const MAX_BYTES: usize = 400;
}

/// Package manager protocol (`pkgd`, spec Section 5.6).
pub mod pkg {
    /// Reply bytes: one line per package `name version kind size installed updatable`.
    pub const LIST: u64 = 1;
    /// Request bytes: package name. Reply label 0 bytes = `name version digest`; 1 = error.
    pub const INSTALL: u64 = 2;
    /// Reinstall every installed package whose repository digest changed. Reply bytes.
    pub const UPDATE: u64 = 3;
    /// Request bytes: package name.
    pub const REMOVE: u64 = 4;
    /// Request bytes: `ip:port` of the repository.
    pub const SET_REPO: u64 = 5;
    /// Request bytes: file name (a program binary or `<name>.manifest.toml`). Reply
    /// label 0: one Frame cap holding the file, data[0] = length, bytes = package version.
    /// Label 1: not installed.
    pub const FILE: u64 = 6;
    /// Reply bytes: repository address and the installed set.
    pub const INFO: u64 = 7;
    /// Store query: bytes = `ls` (one line per ref then per unaliased object, each
    /// `digest\tsize\talias\tversion\ttags\tpath`), `refs` (aliased only), `verify` or
    /// `gc`; data[0] = byte offset into the text. Reply label 0: data[0] = total text
    /// bytes, bytes from data[1] = a page of it.
    pub const CAS: u64 = 8;
    /// Reply bytes: `kernel <version>` of the kernel file on the ESP, or `unknown`.
    pub const KERNEL_INFO: u64 = 9;
    /// Start storing an object in chunks. Request bytes = `alias version tags [path]` (tags
    /// comma separated; version `-` when there is none; `path` = where to link the object in
    /// the tree, absolute). Reply label 0: data[0] = transfer id.
    pub const CAS_PUT_BEGIN: u64 = 10;
    /// Append to a transfer: data[0] = id, data[1] = bytes, cap[0] = a Frame holding them
    /// from its start. The object is hashed as it arrives.
    pub const CAS_PUT_CHUNK: u64 = 11;
    /// Finish a transfer: data[0] = id. Reply label 0: data[0] = size, data[1] = 1 when the
    /// object was already in the store, bytes from data[2] = the BLAKE3 digest (hex).
    pub const CAS_PUT_END: u64 = 12;
    /// Find an object: bytes = an alias, a tree path or a digest prefix. Reply label 0:
    /// data[0] = size, bytes from data[1] = `digest\0object-path\0refs\0tree-path` (the
    /// object path is where it is stored, readable with `fs::READ_FRAME`; the tree path is
    /// its human name in the file system, or empty).
    pub const CAS_GET: u64 = 13;
    /// Drop an unfinished transfer: data[0] = id.
    pub const CAS_PUT_ABORT: u64 = 14;
    /// Link an object at a path: bytes = `what\0path` (`what` as for CAS_GET). Reply label
    /// 0: bytes = digest.
    pub const CAS_LINK: u64 = 15;
}

/// Fabric service protocol (`fabricd`, spec Section 3.5).
pub mod fabric {
    /// Reply: data[0] = node count n; then per node 5 words: id (u64, MAC), ipv4 (u32),
    /// rtt_us (u64, u64::MAX = unknown), uptime_ms, last_seen_ms_ago; then names as a
    /// byte payload: each name NUL-terminated, in order.
    pub const NODES: u64 = 1;
    /// Request: bytes = node name or dotted IPv4. Reply label 0 = found, data[0] = rtt_us,
    /// data[1] = ipv4; label 1 = unknown.
    pub const PING_INFO: u64 = 2;
    /// Request: bytes = new name for this node.
    pub const SET_NAME: u64 = 3;
    /// Reply: this node's id, ipv4 and name (same layout as one NODES entry).
    pub const SELF: u64 = 4;
    /// Request: bytes = service name, one Endpoint cap (SEND). Registers a local service;
    /// the name is gossiped to every node. Reply label 0 ok, 1 full/invalid.
    pub const REGISTER: u64 = 5;
    /// Request: bytes = `name` or `name@node`. Reply label 0 with one Endpoint cap (SEND):
    /// the real endpoint when local, a proxy when remote. Label 1 = not found.
    pub const LOOKUP: u64 = 6;
    /// Reply: data[0] = n, then a byte payload of n entries `name@node` NUL-terminated.
    pub const SERVICES: u64 = 7;
    /// Request: bytes = feature tag to advertise for this node (e.g. `gpu`).
    pub const FEATURE_ADD: u64 = 8;
    /// Request: bytes = feature tag to stop advertising.
    pub const FEATURE_DEL: u64 = 9;
    /// Words per node entry in a NODES reply: id, ipv4, rtt_us, uptime_ms, ago_ms,
    /// free_mib, cpus, cpu_pct, runq. The byte payload holds `name\0features\0` per node.
    pub const NODE_WORDS: usize = 9;
    pub const MAX_FEATURES: usize = 8;
    pub const MAX_NAME: usize = 32;
    pub const MAX_NODES: usize = 16;
    pub const MAX_SERVICES_PER_NODE: usize = 8;
    /// Data words a proxied message may carry (bounded by one UDP datagram through netd).
    pub const MAX_PROXY_WORDS: usize = 100;
    /// Reply label a proxy uses when the remote call did not complete; data[0] = reason.
    pub const PROXY_ERROR: u64 = u64::MAX;
    pub const ERR_TIMEOUT: u64 = 1;
    pub const ERR_NO_SERVICE: u64 = 2;
    pub const ERR_CALL_FAILED: u64 = 3;
    pub const ERR_NODE_GONE: u64 = 4;
}

/// Process manager protocol (`procd`, spec Sections 3.5 to 3.7).
pub mod procd {
    /// Request: bytes = `program\0args\0console_ref\0node_hint\0` where `node_hint` is a
    /// node name, `*` for any, or empty for the launching node. Reply label 0: data[0] = pid,
    /// bytes = `node` the first component landed on; label 1: bytes = error text.
    pub const RUN: u64 = 1;
    /// Internal, node to node: start one component here. bytes =
    /// `binary\0args\0console_ref\0program\0component\0reason\0`. Reply label 0: data[0] = pid.
    pub const SPAWN: u64 = 2;
    /// Reply: data[0] = n; per process 4 words: pid, state (0 running, 1 exited, 2 killed),
    /// threads, cpu_ms; bytes = `program/component\0reason\0` per process.
    pub const LIST: u64 = 3;
    /// Request: data[0] = pid (local). Reply label 0 ok, 1 not found.
    pub const KILL: u64 = 4;
    /// Request: data[0] = pid (local). Reply label 0: bytes = `program/component\0reason\0`.
    pub const WHERE: u64 = 5;
    /// Request: bytes = `program\0node_hint\0`. Dry-run placement. Reply label 0: bytes =
    /// one line per component `component: node (reason)`; label 1: bytes = error.
    pub const EXPLAIN: u64 = 6;
    /// Request: data[0] = pid (local), one Notification cap (SEND), data[1] = bits.
    /// Signalled on every state change of that process (exit, kill, move).
    pub const SUBSCRIBE: u64 = 7;
    /// Node to node. bytes = `label\0reason\0console_ref\0priority\0movable\0history\0`,
    /// data[0] = total blob bytes. Reply label 0: data[0] = transfer id.
    pub const MIGRATE_BEGIN: u64 = 8;
    /// Node to node. data[0] = transfer id, data[1] = offset, bytes from data[2].
    pub const MIGRATE_CHUNK: u64 = 9;
    /// Node to node. data[0] = transfer id. Reply label 0: data[0] = new pid; else bytes = error.
    pub const MIGRATE_END: u64 = 10;
    pub const STATE_MOVED: u64 = 3;
    pub const STATE_RUNNING: u64 = 0;
    pub const STATE_EXITED: u64 = 1;
    pub const STATE_KILLED: u64 = 2;
}

/// Console service protocol (user space, but shared by every client).
pub mod console {
    /// data[0] = byte count, bytes packed from data[1].
    pub const WRITE: u64 = 1;
    /// Reply: data[0] = the console instance (changes when the console is restarted by a
    /// package update: subscribers are gone, subscribe again), bytes packed from data[1].
    pub const READ: u64 = 2;
    /// Reply carries one Notification cap signalled whenever input arrives.
    pub const SUBSCRIBE: u64 = 3;
    /// Clear the screen.
    pub const CLEAR: u64 = 4;
    /// Maximum payload bytes per WRITE/READ.
    pub const MAX_BYTES: usize = (super::IPC_DATA_WORDS - 1) * 8;
}
