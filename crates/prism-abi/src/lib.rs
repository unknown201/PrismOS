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
/// Where procd puts a position-independent program, and where it puts the shared C
/// library of a dynamically linked one (docs/proposals/2026-11-29-native-node.md,
/// "Dynamic linking"): the library's start code finds the program's headers at the first.
pub const PROGRAM_BASE: u64 = 0x0000_0000_0040_0000;
pub const LIBC_BASE: u64 = 0x0000_0100_0000_0000;
/// The installed object that is the shared C library and every dynamic program's interpreter.
pub const LIBC_NAME: &str = "libc.so";

/// Default user stack size handed to new threads by `prism-rt`.
pub const USER_STACK_SIZE: u64 = 256 * 1024;
/// Capability slots a process may use unless its creator asks for more (`ProcCreate`).
pub const CAP_SLOTS_DEFAULT: u64 = 1 << 16;
/// The most capability slots any process may have (linuxd: a frame capability per
/// populated chunk of every Linux program's memory).
pub const CAP_SLOTS_MAX: u64 = 1 << 20;
/// How far past the slots a process has used an explicit destination slot may lie
/// (`CapCopy`, `CapMint`): the table grows with use, never to a far slot at once.
pub const CAP_SLOT_REACH: u64 = 4096;

/// Syscall numbers (`rax`). Arguments in rdi, rsi, rdx, r10, r8, r9. Result in rax
/// (negative = `Error`), second result in rdx.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syscall {
    // Debug / misc
    /// (ptr, len): write bytes to the kernel debug log.
    DebugLog = 0,
    Yield = 1,
    /// (clear address | 0): the calling thread ends. With an address (a 4-byte aligned
    /// word of the process), the kernel writes 0 there and wakes the word's futex waiters
    /// once the thread can run no more user code: what a `pthread_join` waits for before
    /// it frees the thread's stack.
    ThreadExit = 2,
    /// -> uptime in milliseconds
    Uptime = 3,
    /// (notification, ms, bits): one-shot timer that signals `bits` after `ms`
    TimerSet = 4,
    /// -> uptime in microseconds
    UptimeUs = 5,
    /// -> idle CPU time in microseconds; rdx = runnable threads waiting (run-queue depth)
    SysInfo = 6,
    /// (cpu) -> that CPU's idle microseconds since boot; rdx = its waiting threads; rsi =
    /// its busy percent over the last second. (cpu | 1 << 32) -> its local APIC id instead.
    /// InvalidArgument past the last CPU.
    CpuInfo = 7,
    /// -> lock acquisitions (process capability tables, address spaces) that had to wait;
    /// rdx = all acquisitions; rsi = threads handed to idle CPUs so far.
    LockStats = 8,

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
    /// PoolInfo(pool): rax = remaining pages, rdx = original budget pages.
    PoolInfo = 24,

    // Processes and threads
    /// (flags, cap slot limit; 0 = CAP_SLOTS_DEFAULT, at most CAP_SLOTS_MAX, the memory pool
    /// its kernel memory is charged to; 0 = the caller's MEMORY_POOL) -> Process cap.
    /// Needs ProcFlags::SPAWN.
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
    /// (power, how), `power` a PowerControl capability (init's alone, slots::POWER; review 3
    /// H4 step 2: the drivers' IRQ_CONTROL no longer restarts the machine): how = 0 resets the machine and 1 turns it off (ACPI S5); neither
    /// returns, but 1 fails with Unsupported where the machine cannot. how = 2 does nothing
    /// and returns where the power button is read: interrupt | event port << 16 | event
    /// block length << 32, or 0 when the machine has no fixed power button.
    Reboot = 70,
    /// Finish a parked foreign syscall: a = thread cap; the caller's IPC buffer is the
    /// reply (same labels as a supervisor reply).
    ForeignResume = 71,
    /// (thread): make a running foreign thread call its supervisor with an `INTERRUPT`
    /// message at its next return to user mode (signal delivery to a thread that is not
    /// in a syscall). The flag is cleared by any supervisor reply.
    ForeignInterrupt = 72,
    /// () -> Unix milliseconds (the CMOS clock read at boot plus the uptime since); 0 when
    /// the machine has no usable clock.
    WallMs = 73,
    /// (pool, frames) -> a new MemoryPool cap: a budget of `frames` that also draws on
    /// `pool`, so it can never hand out more than its parent has left. Frames return to
    /// the pool (and its parents) they came from when their last capability goes.
    PoolSplit = 74,
    /// (cpu): move the calling thread to CPU `cpu` and pin it there: it is never stolen
    /// by an idle CPU nor rehomed, so objects it creates afterwards belong to that CPU.
    CpuPin = 75,
    /// (process, endpoint, cpu): the supervisor for `process`'s threads while they run on
    /// CPU `cpu` (`ProcSetSupervisor` sets the one used on CPUs without their own). An
    /// endpoint owned by the CPU it serves lets a syscall stay on its CPU.
    ProcSetSupervisorOn = 76,
    /// (ptr, len): raw bytes to the serial console, written under the kernel's serial
    /// lock so they never interleave with kernel log lines from other CPUs.
    SerialWrite = 77,
    /// Take access away from mapped pages in place: (process, vaddr, count, rights kept,
    /// flags: bit 0 = no TLB shootdown now, `MemFlush` later).
    MemProtect = 78,
    /// Shoot down the TLBs for a process's table: after lazy `MemProtect`/`MemUnmap`
    /// calls, before their effect is relied on; frees the lazily unmapped frames.
    MemFlush = 79,
    /// Physical memory: free frames (rdx = total frames, rsi = frames holding page tables).
    MemStats = 80,
    /// Wake futex waiters of a word in a process: (process, address, max). For the
    /// supervisor of foreign threads, whose futex waits the kernel holds.
    FutexWake = 81,
    /// (base): the calling native thread's FS base from now on (its thread-local storage;
    /// a user-half address). Saved with the thread: it follows it across context switches
    /// and CPUs. Until a thread calls this its FS base is its IPC page, as before; its GS
    /// base is always its IPC page, which is how a runtime that gave FS to a C library
    /// finds its `ThreadBlock` (`prism-rt`'s feature `tls`). InvalidArgument for a foreign
    /// thread (its supervisor sets FS through the register reply) or a kernel address.
    ThreadSetFsBase = 95,
    /// (address, expected, timeout in microseconds | 0 for none): sleep while the 32-bit
    /// word at `address` in the caller's process holds `expected`, until `FutexWake` on
    /// that address (returns 0). `WouldBlock` if the word holds something else (checked
    /// under the lock a waker takes, so a change followed by a wake is never missed),
    /// `TimedOut` after the timeout, `Fault` for a word not mapped or misaligned. The key
    /// is (process, address): one process cannot wait on or wake another's words.
    FutexWait = 96,
    /// (entry | 0): the calling process's fault handler. A native thread of it that
    /// faults (a page fault the kernel does not serve, a general protection fault, an
    /// invalid opcode, a divide error...) enters `entry(frame: *mut FaultFrame)` on its
    /// fault stack instead of being killed; see `fault`. 0 takes the handler away.
    FaultHandler = 97,
    /// (stack top | 0): the stack the calling thread's fault handler runs on (a stack
    /// overflow cannot be handled on the stack that overflowed). 0: its current stack,
    /// below the red zone.
    FaultStack = 98,
    /// (frame): end a fault handler: the registers, rip, rsp and status flags of the
    /// `FaultFrame` at `frame` are loaded and the thread continues there.
    FaultReturn = 99,
    /// (thread index): interrupt a native thread of the caller's own process. If it sleeps
    /// in `FutexWait`, or enters one before anything else takes the interrupt, the wait
    /// ends with `Interrupted`. Otherwise, when it next returns to its own code from an
    /// interrupt (the timer's at the latest), it enters the process's fault handler with
    /// `fault::INTERRUPT` as the vector and its registers in the frame, as for a fault;
    /// `FaultReturn` continues it. One interrupt is remembered a thread; it waits while
    /// the thread is inside its fault handler. A C library's signals are built on it.
    ThreadInterrupt = 100,
    /// (address | 0): where a native thread of the calling process continues when its
    /// fault cannot be handed to the fault handler: the handler's frame cannot be written
    /// (the thread's stack cannot grow for want of memory, or is gone), or the fault is
    /// inside the handler. The code there must need no stack and no register: it ends
    /// the process (`ProcDestroy` on itself). The kernel says on the console why. With
    /// none (0, the default) such a thread is killed alone, as before.
    FaultLast = 101,
    /// Kernel counters for `top`: futex waits (rax), wakes (rdx), timeouts (rsi), threads
    /// parked in a futex wait now (r8), and a mask of CPUs whose inbox holds messages
    /// not yet drained (r9).
    KernelStats = 82,
    /// Print futex waits older than (seconds) on the kernel console; returns how many.
    FutexReport = 83,
    /// What a process's page tables hold at an address (process, vaddr): the physical
    /// address (rax) and the rights (rdx). A supervisor compares it with its own record
    /// when a fault it answered "run again" comes back.
    MemQuery = 84,
    /// (1: start, 0: stop and report): the kernel's profiler (tick samples per process,
    /// thread and code address; time per kind of kernel entry). The report goes to the
    /// kernel console only.
    Prof = 85,
    /// Page-table bits of `count` (1..=64) pages: (process | 0 = self, vaddr, count) ->
    /// rax = pages present, rdx = present mask, rsi = accessed mask, r8 = dirty mask
    /// (bit i = page i). Read only: never clears the bits. Same rights as `MemQuery`.
    MemScan = 86,
    /// (pool, pages) -> AnonMem cap: anonymous memory of `pages` 4 KiB pages (at most
    /// 2^30), filled with zeroed frames charged to `pool` on first touch. `MemMap` of it
    /// maps a range lazily (no page-table entries); the kernel fills a page when it is
    /// first touched through any mapping, without asking the supervisor.
    AnonCreate = 87,
    /// (anon) -> pages present; rdx = of them shared with another object (since a
    /// clone), rsi = pages counted once over all holders in 1/1024 page (a shared page
    /// adds 1024 / its share count), r8 = pages the object spans, r9 = pages filled by
    /// kernel faults (low 32 bits) and copied by copy-on-write faults (high 32 bits)
    /// since boot, all objects.
    AnonStats = 88,
    /// (anon, first page, pages, flags) -> pages freed: they read zero when touched
    /// again. Flags 0: `Busy` while any mapping record covers one of them (an unmapped
    /// one counts until its TLB shootdown has run: `MemFlush`). Flag 1: mapped pages too
    /// (`MADV_DONTNEED`): their entries are cleared everywhere first.
    AnonDecommit = 89,
    /// (dst anon, src anon, first page, pages <= 4096) -> pages copied: the pages `src`
    /// holds in the range become copies in `dst` (charged to `dst`'s pool) where `dst`
    /// holds none.
    AnonCopy = 90,
    /// (anon) -> AnonMem cap: a fork's snapshot holding the same pages copy-on-write
    /// (rdx = pages shared). Every mapping of `anon` loses write access to its present
    /// pages; a write by either side copies the page written (4 KiB).
    AnonClone = 91,
    /// (anon, first page, frame, frame page, pages) -> pages attached: pages of a frame
    /// object (a program image) go into `anon` as pages it shares with the image: mapped
    /// read-only, a write copies 4 KiB. The range must hold no page; `anon` holds the
    /// frame object from then on.
    AnonAttach = 92,
    /// (process | 0, vaddr, len, flags: bit 0 write): make the range present (writable)
    /// before it is accessed, as faults would: untouched anonymous pages filled, shared
    /// ones copied for a write. `OutOfMemory` when the object's pool or the frames run
    /// out (instead of a fault the caller cannot survive), `NoRights`, `Fault`.
    MemTouch = 93,
    /// (frame, first page, pages, rights) -> a Frame cap covering only those pages of
    /// `frame` (they stay its frames: nothing is copied or charged). Its rights are the
    /// given ones within the source capability's (never wider); mapping through it reaches
    /// no page outside the range. InvalidArgument for a range outside the frame.
    FrameSub = 94,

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
            7 => CpuInfo,
            8 => LockStats,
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
            73 => WallMs,
            74 => PoolSplit,
            75 => CpuPin,
            76 => ProcSetSupervisorOn,
            77 => SerialWrite,
            78 => MemProtect,
            79 => MemFlush,
            80 => MemStats,
            81 => FutexWake,
            82 => KernelStats,
            83 => FutexReport,
            84 => MemQuery,
            85 => Prof,
            86 => MemScan,
            87 => AnonCreate,
            88 => AnonStats,
            89 => AnonDecommit,
            90 => AnonCopy,
            91 => AnonClone,
            92 => AnonAttach,
            93 => MemTouch,
            94 => FrameSub,
            95 => ThreadSetFsBase,
            96 => FutexWait,
            97 => FaultHandler,
            98 => FaultStack,
            99 => FaultReturn,
            100 => ThreadInterrupt,
            101 => FaultLast,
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
    /// A wait's timeout passed (`FutexWait`).
    TimedOut = -17,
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
            -17 => TimedOut,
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
        /// May read the kernel's diagnostics (FutexReport: other processes' names and
        /// futex addresses; KernelStats, LockStats; Prof) and write raw kernel log lines
        /// (DebugLog; without it each line is prefixed with the process's name, so a
        /// program cannot pass its words off as the kernel's or a service's). Given by
        /// a creator that has it: the kernel gives it to init, init to its services,
        /// procd to the programs of the system and the console.
        const DIAGNOSTICS = 1 << 1;
        /// May create processes (`ProcCreate`): each has kernel tables and threads of its
        /// own. Passed on like DIAGNOSTICS: the kernel gives it to init, init to procd and
        /// the node-wide linuxd, procd to linuxd instances (a Linux program's fork is a
        /// process its instance makes) and to the console's and the system's programs.
        const SPAWN = 1 << 2;
        /// May make memory executable in itself (a program whose manifest says `jit =
        /// true`: a language runtime that compiles code as it runs). Without it a native
        /// process's own `MemMap` with EXEC is refused. With it alone, no mapping is
        /// writable and executable at once (see JIT_WX). Given by a creator with SPAWN
        /// (procd, from the manifest).
        const JIT = 1 << 3;
        /// May have memory that is writable and executable at once (a program whose
        /// manifest says `jit = "write-execute"`: a runtime such as V8, which patches
        /// its code pages in place). The W^X rule does not hold in such a process: a
        /// wrong write in it can become running code. Every other native process,
        /// `jit = true` ones included, keeps the rule. Given with JIT, by a creator
        /// with SPAWN (procd, from the manifest).
        const JIT_WX = 1 << 4;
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
    /// Page-granular anonymous memory filled on first touch (`AnonCreate`).
    AnonMem = 12,
    /// Restart, power off and the power button (`Reboot`): the root process's alone.
    PowerControl = 13,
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
            12 => AnonMem,
            13 => PowerControl,
            _ => Null,
        }
    }
}

/// Thread priorities: 0 (idle) .. 15 (highest). Default for new threads is 8.
pub const PRIORITY_MAX: u64 = 15;
pub const PRIORITY_DEFAULT: u64 = 8;

/// IPC buffer layout. One page per thread, starting with the thread block.
pub const IPC_DATA_WORDS: usize = 120;
/// Capabilities per message (6: linuxd's EXEC carries process, console, ELF, rootfs and
/// network).
pub const IPC_CAP_SLOTS: usize = 6;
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
    /// A word the program keeps per thread (the kernel never touches it).
    pub local: u64,
    pub _reserved: [u64; 5],
    pub ipc: IpcBuffer,
}

/// The frame a native thread's fault handler gets (`Syscall::FaultHandler`): 64-bit words
/// in this order. The handler may change the registers, `RIP`, `RSP` and the status flags
/// before `FaultReturn`; `VECTOR`, `ERROR` and `ADDRESS` are for it to read.
pub mod fault {
    pub const RAX: usize = 0;
    pub const RBX: usize = 1;
    pub const RCX: usize = 2;
    pub const RDX: usize = 3;
    pub const RSI: usize = 4;
    pub const RDI: usize = 5;
    pub const RBP: usize = 6;
    pub const RSP: usize = 7;
    pub const R8: usize = 8;
    pub const R9: usize = 9;
    pub const R10: usize = 10;
    pub const R11: usize = 11;
    pub const R12: usize = 12;
    pub const R13: usize = 13;
    pub const R14: usize = 14;
    pub const R15: usize = 15;
    pub const RIP: usize = 16;
    pub const RFLAGS: usize = 17;
    /// The CPU exception: 14 a page fault, 13 general protection, 6 invalid opcode, 0 divide.
    pub const VECTOR: usize = 18;
    /// The exception's error code. For a page fault: bit 1 a write, bit 4 an instruction
    /// fetch, bit 0 the page was present. Bit 0 is the CPU's word and no more: a page whose
    /// protection forbids the access but that has not been touched since it was mapped
    /// faults as not present.
    pub const ERROR: usize = 19;
    /// The address a page fault was for (0 for other exceptions).
    pub const ADDRESS: usize = 20;
    /// `VECTOR` of a frame that is no CPU exception: the thread was interrupted on request
    /// (`Syscall::ThreadInterrupt`).
    pub const INTERRUPT: u64 = 0x200;
    pub const WORDS: usize = 21;
    pub const BYTES: usize = WORDS * 8;
    pub const ERROR_PRESENT: u64 = 1;
    pub const ERROR_WRITE: u64 = 2;
    pub const ERROR_EXEC: u64 = 16;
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
    /// The root process's (init's) PowerControl capability, for `Reboot`. Init keeps it
    /// and gives it to no one; in a program's table slot 7 is LINK.
    pub const POWER: CapSlot = 7;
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
    /// A program's capability to `authd` (manifest service `auth`), granted before it starts.
    pub const AUTH: CapSlot = 16;
    /// A native program's second network that is not the internal one (a `vif+=` of its
    /// workload, such as the camera VLAN beside the LAN at `ARG1`; the internal network
    /// stays at `ARG7`), granted by `procd` before it starts.
    pub const NETWORK2: CapSlot = 17;
    /// A native program's link to procd (`link`): an endpoint capability whose badge is the
    /// program's own process id, so procd knows which process asks. Given to a program
    /// whose manifest lists `spawn`, and to every child such a program starts.
    pub const LINK: CapSlot = 7;
    /// The notification procd signals when something of the process's changed: a child
    /// ended, a shared pipe moved. Given with `LINK`.
    pub const LINK_NTF: CapSlot = 18;
    /// A child's start block (`link::SPAWN`): one frame, mapped by the child's C library.
    pub const SPAWN_BLOCK: CapSlot = 19;
    /// The shared pipes a child inherits: frame `i` of `link::SPAWN` at `PIPE0 + i`.
    pub const PIPE0: CapSlot = 20;
    /// A forked child's own copy of its parent's mapped memory (`link::FORK`): the
    /// anonymous-memory object its C library maps its `mmap` regions from.
    pub const FORK_ARENA: CapSlot = PIPE0 + crate::link::SPAWN_PIPES as CapSlot;
}

/// A native process and procd (docs/proposals/2026-11-29-native-node.md, "Processes"):
/// requests on the capability at `slots::LINK`. Its badge is the caller's process id
/// (procd mints it; the program cannot), so every request is about the caller itself, its
/// children, or the pipes it holds. Reply label 0 unless said; label 1: data[0] = errno.
pub mod link {
    /// Reply: data[0] = the caller's process id, data[1] = its parent's (0: none).
    pub const WHOAMI: u64 = 1;
    /// Start a child: a native program of the same principal, with the services its
    /// manifest lists that the caller holds itself and that are inheritable (`INHERIT`).
    /// Needs `spawn` among the caller's services. data[0] = n, the pipes to hand over,
    /// data[1..=n] = `pipe id | ends << 32` (ends the child gets: `END_READ`, `END_WRITE`;
    /// the caller must hold them), bytes from data[n + 1] = the program's name; cap[0] =
    /// the start block (a frame the child's C library reads: arguments, environment,
    /// descriptors), cap[1] = the console for the child (the caller's own; without one the
    /// child gets the node's). Reply: data[0] = the child's process id.
    /// `SPAWN_DETACHED` in data[0] marks the child as one that goes on after its parent:
    /// `KILL` and `SIGNAL` of it are open to every process of its tree. It ends with the
    /// tree like any other.
    pub const SPAWN: u64 = 2;
    pub const SPAWN_DETACHED: u64 = 1 << 32;
    /// The caller ends: data[0] = its wait status (`exit code << 8`, or the signal that
    /// ended it). Kept for its parent's `WAIT`.
    pub const EXIT: u64 = 3;
    /// A child that ended: data[0] = its process id (0: any child). Reply label 0: data[0]
    /// = process id, data[1] = wait status (a child that ended without `EXIT`, or was
    /// killed: the signal's number); the child is forgotten. Label 2: none has ended yet.
    /// Label 1 with ECHILD: no such child.
    pub const WAIT: u64 = 4;
    /// End a child, or a running process of the caller's tree: data[0] = its process
    /// id, data[1] = the signal to report as its end.
    pub const KILL: u64 = 5;
    /// Share a pipe with children to come: cap[0] = its frame (`PIPE_PAGES` pages, a
    /// `PipeHeader` first), data[0] = the ends the caller holds. procd keeps the header's
    /// `readers` and `writers` (the processes holding each end) from then on. Reply:
    /// data[0] = the pipe's id.
    pub const PIPE_SHARE: u64 = 6;
    /// The caller closed ends of a pipe: data[0] = id, data[1] = the ends.
    pub const PIPE_CLOSE: u64 = 7;
    /// The caller changed a pipe (wrote, read): data[0] = id. The other processes holding
    /// it are signalled (`slots::LINK_NTF`).
    pub const PIPE_WAKE: u64 = 8;

    /// The TCP sockets the caller's next `SPAWN` hands to the child: data[0] = n,
    /// data[1..=n] = their handles at netd. A child that is put on the caller's network
    /// (it lists `net`, and the caller has a network) becomes a holder of each, attested
    /// by procd to netd; a child on another network gets none. Replaces an earlier offer.
    pub const NET_OFFER: u64 = 23;
    /// Reply: data[0] = 1 if procd made the caller a holder of the sockets its parent
    /// offered (then the handles in its start block are good on its network), else 0.
    pub const NET_HELD: u64 = 24;
    /// Store handles the caller's next `SPAWN`, `FORK` or `EXEC` hands to the child:
    /// data[0] = n (at most `FILE_OFFER_MAX`), data[1..=n]. Adds to what was offered
    /// since the caller's last start of a child. procd tells the store that the child
    /// holds them too (`store::SHARE`), before the caller's request returns.
    pub const FILE_OFFER: u64 = 36;
    pub const FILE_OFFER_MAX: usize = 48;
    /// Reply: data[0] = 1 if the store took procd's word for every store handle the
    /// caller's parent offered (the handles in its start block are then its own too).
    pub const FILES_HELD: u64 = 37;
    /// The most sockets one `SPAWN` hands over.
    pub const SPAWN_SOCKETS: usize = 64;

    /// A signal for a child, or for a running process of the caller's tree: data[0] =
    /// its process id, data[1] = the signal. The child's
    /// C library takes it with `SIGNALS` and acts on it (its handler, or the default).
    pub const SIGNAL: u64 = 9;
    /// Reply: data[0] = the signals sent to the caller since it last asked, bit `n - 1`
    /// for signal `n`.
    pub const SIGNALS: u64 = 10;

    /// An advisory lock on a store file (`flock`, `fcntl` F_SETLK), kept for the caller's
    /// principal: data[0] = the file's node id, data[1] = the lock's owner in the caller
    /// (0: the process, an `fcntl` lock; anything else: one open file, an `flock` lock;
    /// the two kinds do not see each other), data[2] = `LOCK_UNLOCK`, `LOCK_SHARED` or
    /// `LOCK_EXCLUSIVE`, with `LOCK_TEST` to ask only, data[3] = first byte, data[4] =
    /// the byte after the last (u64::MAX: to the end). Reply label 0: done (a test: data[0]
    /// = 0, nothing is in the way). Label 2: a lock of another owner is in the way,
    /// data[0] = its kind, data[1] = first byte, data[2] = end, data[3] = its process; the
    /// caller is signalled `NTF_LOCK` when a lock of this principal goes.
    pub const LOCK: u64 = 11;
    /// Every lock of owner data[1] of the caller on file data[0] goes (a close).
    pub const LOCK_DROP: u64 = 12;
    /// A shared mapping of a store file (`mmap` with MAP_SHARED): data[0] = the file's
    /// node id, data[1] = the first page of the file mapped, data[2] = pages, cap[0] = a
    /// frame of that many pages holding the file's bytes. The first process to ask gives
    /// the mapping its frame; a later one of the same principal, asking for the same
    /// pages of the same file, is given that frame and maps it instead of its own. Reply:
    /// data[0] = the mapping's id, data[1] = 1 with cap[0] = the frame to use instead.
    pub const MAP_SHARE: u64 = 13;
    /// The caller unmapped the mapping data[0]. The record goes with its last holder.
    pub const MAP_UNSHARE: u64 = 14;
    /// A name for a stream socket (`bind` of an AF_UNIX socket), among the caller's
    /// principal: bytes from data[0] = the path. Reply: data[0] = the listener's id.
    /// Label 1 with EADDRINUSE while a process holds the name.
    pub const UNIX_BIND: u64 = 15;
    /// The listener data[0] takes connections from now on (`listen`).
    pub const UNIX_LISTEN: u64 = 16;
    /// Connect to a name: data[0] = the shared pipe the caller reads from, data[1] = the
    /// one it writes to (both the caller's, `PIPE_SHARE`), bytes from data[2] = the path.
    /// The listening process becomes a holder of the other end of each and finds the
    /// connection with `UNIX_ACCEPT`. Label 1 with ECONNREFUSED: nobody listens there.
    pub const UNIX_CONNECT: u64 = 17;
    /// The next connection of listener data[0]: reply data[0] = the pipe the caller
    /// reads from (the connecting side's writing pipe), data[1] = the one it writes to,
    /// cap[0] and cap[1] = their frames. Label 2: none waits.
    /// With data[1] = 1 it is only asked: label 0 if one waits (it stays), 2 if none.
    pub const UNIX_ACCEPT: u64 = 18;
    /// The listener data[0] is closed: its name is free, connections nobody accepted end.
    pub const UNIX_CLOSE: u64 = 19;

    /// Open an installed shared object by its file name (bytes from data[0]). Reply:
    /// data[0] = the library's id, data[1] = its length in bytes, cap[0] = a frame
    /// holding the file, readable only. procd keeps the frame for as long as a process
    /// that opened the library lives (its text stays shared). Any linked process may open any installed
    /// shared object: it is the machine's file, and code loaded from it runs with the
    /// loading process's own authority. (The seam for a per-principal permission, should
    /// one be wanted, is this request.) Label 1 with ENOENT: nothing installed has that
    /// name; ENOEXEC: it is not a shared object procd will map.
    pub const LIB_OPEN: u64 = 20;
    /// Map pages of an open library executable in the caller: data[0] = the library's id,
    /// data[1] = the first page of the file, data[2] = pages, data[3] = the address in
    /// the caller. They must lie inside a segment the file marks executable. The pages
    /// are procd's frame, mapped readable and executable, never writable.
    pub const LIB_EXEC: u64 = 21;

    /// The archive the caller's manifest carries (`app = "<name>.tar"` in its component):
    /// reply data[0] = where the archive starts in the frame, data[1] = its length in
    /// bytes, cap[0] = a frame holding it, readable only. A program gets its own
    /// archive and no other's: procd reads the name from the caller's manifest, never
    /// from the request. Label 1 with ENOENT: its manifest carries none.
    pub const APP_OPEN: u64 = 25;
    /// The time zone data every native program may read (`ZONES_FILE`, the `tzdata`
    /// package's one file: an archive of compiled zones): the reply is APP_OPEN's. The
    /// request names nothing: this file and no other. Label 1 with ENOENT: not installed.
    pub const ZONES_OPEN: u64 = 38;
    /// The installed file ZONES_OPEN gives, and where a native program sees its contents.
    pub const ZONES_FILE: &str = "zoneinfo.tar";
    pub const ZONES_ROOT: &str = "/usr/share/zoneinfo";
    /// Hand descriptors to whoever reads a shared pipe (`sendmsg` with SCM_RIGHTS on a
    /// socket pair): data[0] = the pipe the caller writes (it must hold that end),
    /// data[1] = the pipe's `tail` where the bytes that carry them start, data[2] = n (at
    /// most `PASS_MAX`), then `PASS_WORDS` words a descriptor: its kind (`PASS_*`), two
    /// words procd checks (ends of shared pipes the caller holds: their ids; a TCP socket:
    /// its handle at netd) and three it hands on as they are (the sender's description:
    /// flags, a listener's port and address, a file's position). Nothing is passed that
    /// a child could not be started with: pipe ends the caller holds, and its TCP
    /// sockets, for a taker on the caller's network and of its principal (procd tells
    /// netd who holds a socket, as for a child). Until taken, what was passed is held
    /// for the pipe: its ends stay open and its sockets stay at netd though the sender
    /// closes its own, and all of it goes when the pipe's last reader does.
    pub const PASS: u64 = 26;
    /// The next descriptor passed on a pipe the caller reads: data[0] = the pipe,
    /// data[1] = its `head` after the caller's read (what was passed with bytes before
    /// that is due). Reply label 0: data[0..PASS_WORDS] as in `PASS`, with the kind
    /// `PASS_LOST` for one the caller may not have (a socket of another network); for a
    /// pipe end, cap[0] (and cap[1], a socket pair's second pipe) = its frame, and the
    /// caller holds those ends from now on. Label 2: nothing more is due.
    pub const TAKE: u64 = 27;
    pub const PASS_MAX: usize = 8;
    pub const PASS_WORDS: usize = 6;
    /// `fork` (docs/proposals/2026-11-29-native-node.md, "fork for native programs"): a
    /// new process of the caller's own program, principal, budget and network, with the
    /// caller's memory. data[0] = the count of pipes handed over (as `SPAWN`), then one
    /// word per pipe, then the address the child's first thread starts at, its stack
    /// pointer and its argument. Capabilities: the start block's frame (the descriptors,
    /// as `SPAWN`), the caller's console, the snapshot (an anonymous-memory object: its
    /// first pages are a table, `FORK_MAGIC`, the count of entries, then per entry the
    /// address, the object's page and the count of pages, eight bytes each; what the
    /// entries name follows) and, if the caller has one, a clone of the object its
    /// `mmap` regions are ranges of, which the child gets at `slots::FORK_ARENA`. procd
    /// maps the program's image as for any process, takes the image's writable pages
    /// from the snapshot and maps the snapshot's other entries where they say, never
    /// executable. Reply: data[0] = the child's process id.
    pub const FORK: u64 = 28;
    pub const FORK_MAGIC: u64 = 0x4b52_4f46_4d53_5250;
    /// The most pages a snapshot's table has.
    pub const FORK_TABLE_PAGES: u64 = 16;

    /// Shared memory among the processes of one tree (a workload's first process and
    /// what descends from it): `mmap(MAP_SHARED | MAP_ANONYMOUS)` across a fork, and
    /// System V segments. procd keeps the segment's anonymous-memory object for the tree
    /// and hands it to a process of the tree that asks; it goes when the tree has ended.
    /// `SEG_MAKE`: data[0] = the key (0: none, always a new segment), data[1] = pages,
    /// data[2] = `SEG_CREATE` | `SEG_EXCLUSIVE`, capability: the object, made by the
    /// caller in its own budget. Reply: data[0] = the segment's id, data[1] = its pages,
    /// data[2] = 1 if the caller's object became the segment (0: one with that key was
    /// there; the caller's is not kept). Refused with ENOENT (no such key and not
    /// `SEG_CREATE`), EEXIST, EINVAL, ENOSPC (`SEG_MAX` segments in the tree).
    pub const SEG_MAKE: u64 = 29;
    /// data[0] = a segment's id. Reply: data[0] = its pages, data[1] = how many times
    /// processes have it attached, the object. data[1] = 1: the caller attaches it
    /// (`shmat`): counted for the caller until it says 2, ends or becomes another program,
    /// and for a forked child of it as for itself. data[1] = 2: the caller detached it
    /// once (`shmdt`); no object in the reply.
    pub const SEG_TAKE: u64 = 30;
    /// data[0] = a segment's id: its key is free again (`IPC_RMID`). Processes that have
    /// it keep it, and a forked child of one still gets it.
    pub const SEG_DROP: u64 = 31;
    pub const SEG_CREATE: u64 = 1;
    pub const SEG_EXCLUSIVE: u64 = 2;
    /// The new segment is a semaphore set (`SemSet`, one page): procd keeps it mapped.
    pub const SEG_SEM: u64 = 4;
    pub const SEG_MAX: usize = 256;
    /// A System V semaphore set: a one-page segment that starts with this (the C library
    /// keeps it; procd reads it when a process ends, to give back what the process took
    /// with `SEM_UNDO` and to free the lock if it died holding it). procd goes by the
    /// magic word alone: a page that only looks like a set is changed within itself.
    #[repr(C)]
    pub struct SemSet {
        pub magic: core::sync::atomic::AtomicU32,
        /// 0, or the process that holds the set for a moment (procd's id of it; 1 for procd).
        pub lock: core::sync::atomic::AtomicU32,
        /// Bumped at every change: what a waiting `semop` sleeps on.
        pub changes: core::sync::atomic::AtomicU32,
        /// How many semaphores (0: not set up yet).
        pub count: core::sync::atomic::AtomicU32,
        pub removed: core::sync::atomic::AtomicU32,
        pub mode: core::sync::atomic::AtomicU32,
        /// When it was made, and when `semop` last changed it (seconds).
        pub made: core::sync::atomic::AtomicU64,
        pub changed_at: core::sync::atomic::AtomicU64,
        pub values: [core::sync::atomic::AtomicU32; SEMS_MAX],
        /// Who changed each last.
        pub pids: [core::sync::atomic::AtomicU32; SEMS_MAX],
        pub undo: [SemUndo; SEM_UNDOS],
    }
    /// What a process's end adds to a semaphore (`SEM_UNDO`). `pid` 0: free.
    #[repr(C)]
    pub struct SemUndo {
        pub pid: core::sync::atomic::AtomicU32,
        pub sem: core::sync::atomic::AtomicU16,
        pub adjust: core::sync::atomic::AtomicI16,
    }
    pub const SEM_MAGIC: u32 = 0x5356_534d;
    pub const SEMS_MAX: usize = 250;
    pub const SEM_UNDOS: usize = 128;
    pub const SEM_VALUE_MAX: i64 = 32767;
    const _: () = assert!(core::mem::size_of::<SemSet>() <= 4096);
    /// `execve` for a process that is not its tree's first: as `SPAWN` (no detached
    /// flag), and the new process takes the caller's place: its parent, its children, its
    /// process group and session, and the id its parent knows it by (`WAIT` reports that
    /// id; `KILL` and `SIGNAL` take it). The caller is ended; there is no reply then.
    /// Refused with ENOSYS for a tree's first process (the workload is that process).
    pub const EXEC: u64 = 32;
    /// Process groups and sessions, which are names within a tree and nothing more (a
    /// tree still ends with its first process, whatever session a process is in):
    /// data[0] = `GROUP_*`, data[1] = a process of the caller's tree (0: the caller),
    /// data[2] = the group for `GROUP_SET`. Reply: data[0] = the group or session.
    pub const GROUP: u64 = 33;
    /// A forked child takes its parent's named listener data[0] too (a process of the
    /// same tree must hold it): either accepts from then on, and the name is free when
    /// the last of them has closed it.
    pub const UNIX_JOIN: u64 = 34;
    /// Whether `SPAWN` of the name in the bytes would find a program (the POSIX tool
    /// `bin-NAME`, or `NAME`, that a program may start as its child). Nothing is started.
    /// ENOENT when there is none. A program's `/bin/NAME` exists by this.
    pub const PROGRAM: u64 = 35;
    pub const GROUP_GET: u64 = 0;
    /// `setpgid`: of the caller or a child of its, into its own group or one of its session.
    pub const GROUP_SET: u64 = 1;
    pub const GROUP_SESSION: u64 = 2;
    /// `setsid`: the caller leads a new session and group (EPERM for a group's leader).
    pub const GROUP_NEW_SESSION: u64 = 3;
    /// data[2] of `KILL` and `SIGNAL`: whom data[0] names. `TO_GROUP`: the running
    /// processes of the caller's tree in the group data[0] (0: the caller's own group),
    /// `TO_ALL`: every running process of the tree. The caller itself is never signalled
    /// by procd: the reply's data[0] is 1 if it is among those named.
    pub const TO_PROCESS: u64 = 0;
    pub const TO_GROUP: u64 = 1;
    pub const TO_ALL: u64 = 2;

    pub const PASS_PIPE_READ: u64 = 0;
    pub const PASS_PIPE_WRITE: u64 = 1;
    pub const PASS_PAIR: u64 = 2;
    pub const PASS_TCP: u64 = 3;
    /// Kinds procd only hands on (the taker opens them itself, with its own rights): the
    /// console, /dev/null, a file of the store by its node.
    pub const PASS_CONSOLE: u64 = 4;
    pub const PASS_NULL: u64 = 5;
    pub const PASS_FILE: u64 = 6;
    /// A TCP socket that neither listens nor is connected: nothing of it is at netd yet,
    /// only the address it was bound to (words 4 and 5: port, address). The taker gets a
    /// socket bound the same way; each listens for itself.
    pub const PASS_TCP_NEW: u64 = 7;
    /// A datagram socket: [1] its handle at netd, [2] its peer if it is connected
    /// (bit 63, the address << 16, the port), [4] its port, [5] its address. Held on by
    /// procd for the way like a TCP socket (`net::TCP_HOLD` with `net::HOLD_UDP`).
    pub const PASS_UDP: u64 = 8;
    pub const PASS_LOST: u64 = u64::MAX;
    pub const LOCK_UNLOCK: u64 = 0;
    pub const LOCK_SHARED: u64 = 1;
    pub const LOCK_EXCLUSIVE: u64 = 2;
    pub const LOCK_TEST: u64 = 0x100;
    /// The most connections that wait at one listener.
    pub const UNIX_BACKLOG: usize = 64;
    /// The largest shared file mapping, in pages (64 MiB).
    pub const MAP_PAGES: u64 = 16384;

    /// What `slots::LINK_NTF` is signalled with: a shared pipe moved, a child ended,
    /// signals wait (`SIGNALS`), a file lock went, a connection waits at a listener.
    pub const NTF_PIPE: u64 = 1;
    pub const NTF_CHILD: u64 = 2;
    pub const NTF_SIGNAL: u64 = 4;
    pub const NTF_LOCK: u64 = 8;
    pub const NTF_UNIX: u64 = 16;

    pub const END_READ: u64 = 1;
    pub const END_WRITE: u64 = 2;
    /// The most pipes one `SPAWN` or `FORK` hands over (a socket pair is two). Each is a
    /// word of the request and a capability slot of the child from `slots::PIPE0`.
    pub const SPAWN_PIPES: usize = 64;
    /// A shared pipe: one header page, then the bytes.
    pub const PIPE_PAGES: u64 = 17;
    pub const PIPE_BYTES: u32 = 64 << 10;
    /// The services a child may have from its parent.
    pub const INHERIT: [&str; 5] = ["store", "net", "spawn", "jit", "jit-wx"];

    /// The first page of a shared pipe. `lock` is the process id of whoever is moving
    /// bytes (0: nobody); procd clears it if that process dies. `head` and `tail` count
    /// bytes read and written (wrapping); `readers` and `writers` are procd's alone to
    /// write.
    #[repr(C)]
    pub struct PipeHeader {
        pub lock: core::sync::atomic::AtomicU32,
        pub head: core::sync::atomic::AtomicU32,
        pub tail: core::sync::atomic::AtomicU32,
        pub readers: core::sync::atomic::AtomicU32,
        pub writers: core::sync::atomic::AtomicU32,
        /// Descriptors passed on this pipe and not taken yet (`PASS`, `TAKE`): procd's
        /// alone to write. A reader asks procd only while it is not 0.
        pub passes: core::sync::atomic::AtomicU32,
    }
}

pub const PROGRAM_INFO_MAGIC: u64 = 0x5052_4953_4D4F_5301; // "PRISMOS"

/// The longest command line a program is handed (ProgramInfo::args). 512: a `store fetch`
/// with a URL, a path, a 64-digit BLAKE3 digest and tags did not fit in the 128 it was.
pub const ARGS_MAX: usize = 512;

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
    pub args: [u8; ARGS_MAX],
    /// Name of the node this process runs on (NUL-padded).
    pub node_len: u32,
    pub node: [u8; 32],
}

impl ProgramInfo {
    pub fn args(&self) -> &str {
        core::str::from_utf8(&self.args[..(self.args_len as usize).min(ARGS_MAX)]).unwrap_or("")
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
    /// Request: data[0] = ipv4, data[1] = port, optional data[2] = send buffer and data[3] =
    /// receive buffer in KiB (0 or absent: 8 and 128; at most 1024). Reply label 0:
    /// data[0] = handle.
    pub const TCP_CONNECT: u64 = 10;
    /// Request: data[0] = handle, bytes from data[1]. Reply label 0: data[0] = bytes queued
    /// (less than sent when the window is full; 0 = try again after a notification).
    pub const TCP_SEND: u64 = 11;
    /// Request: data[0] = handle, data[1] = most bytes wanted (absent or 0: MAX_BYTES).
    /// Reply label 0: data[0] = state (0 open, 1 finished: no more data will arrive), bytes
    /// from data[1] (taken from the socket: ask for no more than you can keep).
    /// data[2] != 0: a look only, the bytes stay in the socket (MSG_PEEK).
    pub const TCP_RECV: u64 = 12;
    /// Request: data[0] = handle; data[1] != 0: the caller took bytes its program never read
    /// (the connection is reset, as with unread bytes in netd's own buffer).
    pub const TCP_CLOSE: u64 = 13;
    /// Request: data[0] = handle, data[1] = bits, one Notification cap (SEND). Signalled
    /// when data can be received, data can be sent, or the connection changes state.
    pub const TCP_SUBSCRIBE: u64 = 14;
    pub const TCP_OPEN: u64 = 0;
    pub const TCP_FINISHED: u64 = 1;

    // TCP server sockets (Milestone 4).
    /// Request: data[0] = port, data[1] = backlog (1..=8), optional data[2] = bound IPv4
    /// address (0 = wildcard), optional data[3] = the most connections that may wait for
    /// accept (sockets beyond the backlog are made as connection requests arrive; netd caps
    /// it). Reply label 0: data[0] = listener handle. Label 1: port
    /// in use or bound address unavailable. Loopback stays within the caller's network.
    pub const TCP_LISTEN: u64 = 15;
    /// Request: data[0] = listener handle. Reply label 0: data[0] = connection handle,
    /// data[1] = remote ipv4, data[2] = remote port; label 2: nothing to accept yet.
    pub const TCP_ACCEPT: u64 = 16;
    /// Request: data[0] = handle. Reply label 0: data[0] = readiness bits (READY_*),
    /// data[1] = local ipv4, data[2] = local port, data[3] = remote ipv4, data[4] = remote
    /// port, data[5] = bytes waiting to be received, data[6] = bytes that can be queued
    /// to send now.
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
    /// bytes written. netd drops its copy of the cap. With data[3] != 0 in the request,
    /// data[0] also carries the connection's readiness after the read (READY_* << 8).
    /// With data[4] != 0, a read of at most RECV_INLINE_BYTES comes back in the reply
    /// instead (a byte payload at data[2], the frame untouched).
    pub const TCP_RECV_FRAME: u64 = 19;
    pub const RECV_INLINE_BYTES: usize = MAX_BYTES - 16;
    /// Bulk send: data[0] = handle, data[1] = bytes, data[2] = byte offset into the frame,
    /// cap[0] = a Frame holding them. Reply label 0: data[0] = bytes queued (0 = the window
    /// is full, try again after a notification). netd drops its copy of the cap.
    pub const TCP_SEND_FRAME: u64 = 20;

    // Virtual interfaces (One-machine proposal W2). The badge on a caller's endpoint says
    // which network it is on (its low 32 bits): 0 = the node (substrate: full access),
    // BADGE_OUTBOUND = the node's address for connecting out only (TCP_LISTEN refused with
    // label 3), and BADGE_VIF + id = a workload's own interface (its own MAC and address).
    // TCP calls on a handle act on the network the handle was made on. The high 32 bits are
    // the person the endpoint was made for (user access U3): each person has at most
    // SOCKETS_PER_PERSON sockets open, beyond that TCP_CONNECT answers E_LIMIT.
    pub const BADGE_OUTBOUND: u64 = 1;
    pub const BADGE_VIF: u64 = 16;
    pub const SOCKETS_PER_PERSON: usize = 32;
    pub const E_LIMIT: u64 = 24;
    /// Request (badge 0): data[0] = the principal it is for (0 = the machine). Reply label 0:
    /// cap = an outbound-only endpoint.
    pub const OUTBOUND_CAP: u64 = 30;
    /// `INFO` reply (any badge): data[0] = MAC, data[1] = IPv4 address, data[2] = prefix
    /// length, data[3] = gateway, data[4] = 1, data[5] = the first DNS server the network
    /// learned from DHCP (0 = none), all of the caller's network.
    pub const INFO_DNS: usize = 5;
    /// Look a name up (an A record) with the DNS servers the caller's network got from DHCP:
    /// bytes = the name. Reply label 0: data[0] = a query id; label 2: no DNS server known.
    pub const DNS_QUERY: u64 = 37;
    /// Request: data[0] = the query id. Reply label 0: data[0] = addresses, the IPv4
    /// addresses from data[1]; label 11: not answered yet (ask again); label 1: no such name
    /// (or no answer).
    pub const DNS_RESULT: u64 = 38;
    /// Request (badge 0): data[0] = MAC (low 48 bits), data[1] = mode (VIF_DHCP or
    /// VIF_STATIC), data[2] = ipv4, data[3] = prefix length, data[4] = gateway (for DHCP,
    /// when non-zero: the address to answer at until the lease arrives), bytes from
    /// data[5] = name. A MAC already up is shared (counted). Reply label 0: data[0] = vif id,
    /// cap = the endpoint for it (SEND | GRANT); label 1 = error.
    pub const VIF_UP: u64 = 31;
    pub const VIF_DHCP: u64 = 0;
    pub const VIF_STATIC: u64 = 1;
    /// An interface on the cluster's internal network (gateway proposal G2): data[2] = the
    /// workload's principal (its address is 100.64.<hi>.<lo>/16 and its MAC follow from it;
    /// data[0], [3] and [4] are ignored); bytes = `name\0` and the principals it accepts
    /// connections from (decimal, comma separated; none: any internal peer). Its frames
    /// never reach the LAN: netd carries them to other nodes' netd, sealed.
    pub const VIF_INTERNAL: u64 = 2;
    /// With a mode: the interface starts paused (VIF_PAUSE to start it): a workload
    /// arriving with connections gets its TCP table (VIF_IMPORT) before the interface
    /// answers anything, so no segment of theirs meets an empty table and a reset.
    pub const VIF_PAUSED: u64 = 0x100;
    /// With a mode: the interface's 802.1Q VLAN in bits 16..27 (1..=4094; 0 = the untagged
    /// LAN). Its frames are tagged on the wire and it receives only frames of that VLAN
    /// (VLAN proposal V2). Refused with VIF_INTERNAL.
    pub const VIF_VLAN_SHIFT: u64 = 16;
    pub const VIF_VLAN_MASK: u64 = 0xfff << VIF_VLAN_SHIFT;
    /// Request (badge 0): data[0] = vif id. The last user gone, its sockets are closed and
    /// the interface removed.
    pub const VIF_DOWN: u64 = 32;
    /// Reply bytes: one line per interface `name mac ipv4/prefix users [vlan=<id>]`.
    pub const VIFS: u64 = 33;
    /// Request (badge 0): data[0] = vif id, data[1] = 1 pause / 0 resume. A paused interface
    /// neither receives nor answers (its workload is moving to another node).
    pub const VIF_PAUSE: u64 = 34;
    /// Request (badge 0): data[0] = vif id. Reply label 0: data[0] = bytes, cap = a Frame
    /// holding the interface's TCP table (listeners, backlog, connections with their state)
    /// for VIF_IMPORT on another node (W5: connections survive a move).
    pub const VIF_EXPORT: u64 = 35;
    /// Request (badge 0): data[0] = vif id, data[1] = bytes, cap = the Frame from VIF_EXPORT.
    /// Its table replaces the interface's: the same handles, the connections carried on.
    /// Reply label 0: data[0] = connections restored.
    pub const VIF_IMPORT: u64 = 36;
    /// Request (badge 0, from procd after netd restarted): VIF_UP's words and bytes, the
    /// bytes from data[6], with data[5] = the id the interface had in the netd that ended.
    /// The interface comes up under that id again, so the capabilities its workload holds
    /// (badged with the id) reach it again. Refused for an id this netd could have handed
    /// out itself, one in use, or a shared MAC up under another id. Reply label 0, no cap.
    pub const VIF_RESTORE: u64 = 57;
    /// Who is at the other end of a connection: data[0] = handle. Reply label 0: data[0] =
    /// the peer's principal on the internal network (0: not an internal peer, or unknown),
    /// data[1] = its IPv4 address, data[2] = its port.
    pub const TCP_PEER: u64 = 39;
    /// The cluster secret (badge 0, from init): the internal network's frames between nodes
    /// are sealed with a key derived from it. Empty: they stay on their node.
    pub const SET_KEY: u64 = 40;
    /// UDP port of the internal network's tunnel between nodes' netd.
    pub const INTERNAL_PORT: u16 = 7701;

    // UDP sockets (Linux `SOCK_DGRAM`: DNS, STUN/WebRTC). Handles are indices in the
    // caller's network's UDP table, a space of their own, separate from TCP handles.
    /// Request: data[0] = port (0 = an ephemeral one), data[1] = bound IPv4 address (0 =
    /// any). Reply label 0: data[0] = handle, data[1] = the port. Label 1: port in use;
    /// label 2: no network; label 3: an explicit port on an outbound-only network;
    /// E_LIMIT: the person's socket limit.
    pub const UDP_OPEN: u64 = 41;
    /// Request: data[0] = handle, data[1] = destination IPv4, data[2] = port, data[3] =
    /// bytes (at most UDP_MAX_BYTES), data[4] = byte offset into the frame, cap[0] = a Frame
    /// holding them. Reply label 0: data[0] = bytes sent; label 2: the socket's send buffer
    /// is full (try again after a notification); label 1: no such handle. netd drops its
    /// copy of the cap.
    pub const UDP_SENDTO: u64 = 42;
    /// Request: data[0] = handle, data[1] = max bytes, data[2] = byte offset into the frame,
    /// cap[0] = a Frame to fill. Reply label 0: data[0] = source IPv4, data[1] = source port,
    /// data[2] = bytes written (a longer datagram is truncated); label 2: nothing waiting;
    /// label 1: no such handle.
    pub const UDP_RECVFROM: u64 = 43;
    /// Request: data[0] = handle.
    pub const UDP_CLOSE: u64 = 44;
    /// Request: data[0] = handle, data[1] = bits, one Notification cap (SEND). Signalled
    /// when a datagram arrives on an empty socket.
    pub const UDP_SUBSCRIBE: u64 = 45;
    /// Request: data[0] = handle. Reply label 0: data[0] = readiness bits (READY_RECV,
    /// READY_SEND, READY_OPEN), data[1] = local IPv4 (the network's address), data[2] =
    /// local port, data[3] = bytes of the first waiting datagram.
    pub const UDP_INFO: u64 = 46;
    /// Readiness of many TCP handles of the caller's network in one call (an epoll set):
    /// data[i] = handle, at most IPC_DATA_WORDS. Reply label 0: data[i] = that handle's
    /// readiness bits (READY_*; READY_ERROR alone for a handle that does not exist).
    pub const TCP_READY: u64 = 47;
    /// TCP_NODELAY: data[0] = handle, data[1] != 0 sends small segments at once (Nagle's
    /// algorithm off). On a listener it applies to the connections it accepts from then on.
    pub const TCP_NODELAY: u64 = 48;
    /// A watch set: the TCP handles of the caller's network whose readiness changed since
    /// the caller last asked, so a wait over many connections costs what changed, not what
    /// is registered (an epoll instance). Request: data[0] = bits, one Notification cap
    /// (SEND), signalled with the bits when a handle of the set changes. Reply label 0:
    /// data[0] = the set's id; E_LIMIT: the network has WATCH_SETS sets already.
    pub const TCP_WATCH: u64 = 49;
    /// Request: data[0] = set, data[1] = handle. The handle joins the set (leaving another
    /// set or a TCP_SUBSCRIBE subscription) and is listed at once, so the first
    /// TCP_WATCH_TAKE tells its readiness as it is. Label 1: no such set or handle.
    pub const TCP_WATCH_ADD: u64 = 50;
    /// Request: data[0] = set, data[1] = handle. The handle leaves the set.
    pub const TCP_WATCH_REMOVE: u64 = 51;
    /// Request: data[0] = set. Reply label 0: data[0] = handles still listed after this
    /// reply, then pairs (handle, readiness bits READY_* as of now) of the handles whose
    /// readiness changed since they were last taken, at most WATCH_PAIRS; they leave the
    /// list. A handle's own receive, send or accept that changes its readiness lists it
    /// too (without a signal), so what the caller remembers stays true.
    pub const TCP_WATCH_TAKE: u64 = 52;
    /// Request: data[0] = set. The set ends; its handles stay open, in no set.
    pub const TCP_WATCH_CLOSE: u64 = 53;
    /// From procd only (badge 0): a second process holds a TCP connection or listener (a
    /// child inherits its parent's socket). data[0] = the network (0: the node's, else an
    /// interface's id), data[1] = the handle, data[2] = the new holder's process id,
    /// data[3] = the process that held it so far. The connection closes when every
    /// holder has closed it (`TCP_CLOSE` with its process id in data[2]) or is gone
    /// (`HOLDER_GONE`). Label 1: no such connection.
    pub const TCP_HOLD: u64 = 54;
    /// In `TCP_HOLD`'s handle: the handle is a datagram socket's.
    pub const HOLD_UDP: u64 = 1 << 32;
    /// From procd only: process data[0] ended; what it held it holds no more.
    pub const HOLDER_GONE: u64 = 55;
    /// SO_KEEPALIVE of a connection: data[0] = handle, data[1] = milliseconds of silence
    /// after which a probe is sent, and one again each time that long has passed (0: no
    /// probes), data[2] = milliseconds without a word from the peer after which the
    /// connection is reset (0: never). Remembered for a connection still being made.
    pub const TCP_KEEPALIVE: u64 = 56;
    pub const WATCH_PAIRS: usize = (super::IPC_DATA_WORDS - 1) / 2;
    /// Watch sets a network may have (a program that dies without closing its set leaves
    /// it until the network goes).
    pub const WATCH_SETS: usize = 64;
    /// The largest datagram payload carried (an Ethernet MTU minus IPv4 and UDP headers).
    pub const UDP_MAX_BYTES: usize = 1472;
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
    /// The thread's rflags, after the fault words in every register message (words 18..=20
    /// are zero in a syscall or interrupt message). A `REPLY_REGISTERS` that carries this
    /// word sets the flags in `RFLAGS_USER`; a shorter reply leaves the thread's flags as
    /// they are. A signal handler entered from an interrupt changes the flags, and the
    /// code it interrupted (between a compare and its branch, say) must get its own back.
    pub const R_RFLAGS: usize = 21;
    /// What a supervisor may set of a thread's rflags: the status flags (CF, PF, AF, ZF,
    /// SF, OF) and DF. Never IF, IOPL, TF, NT or AC.
    pub const RFLAGS_USER: u64 = 0xCD5;
    /// `FAULT_VECTOR` of a fault the kernel could not serve for lack of memory: a first
    /// touch or copy-on-write write to anonymous memory (`AnonMem`) with the pool or the
    /// frames used up. The supervisor ends or signals the thread; running it again
    /// faults again.
    pub const FAULT_NO_MEMORY: u64 = 0x100;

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
    /// `linuxd`. caps = [process, console, ELF frame, rootfs tar frame (when data[1] > 0),
    /// network endpoint (when data[3] has EXEC_NET), privileged GPU buffer endpoint
    /// (when data[3] has EXEC_GPU_BUFFER)]; data[0] = ELF bytes, data[1] = rootfs bytes,
    /// data[2] = priority, data[3] = flags (EXEC_TRACE, EXEC_NET, EXEC_GPU_BUFFER), data[4] = the badge
    /// of its owner (the store sees the program as that person; 0 = the machine). Without a
    /// network endpoint the program may only connect out;
    /// bytes from data[5] = `argc\0arg0\0arg1\0...env0\0env1\0`. Reply label 0: data[0] =
    /// Linux pid; label 1: bytes = error text.
    pub const EXEC: u64 = 0x100;
    pub const EXEC_TRACE: u64 = 1;
    pub const EXEC_NET: u64 = 2;
    /// Append a privileged gpud endpoint after the optional network endpoint.
    /// Only trusted linuxd receives it; foreign processes get scoped buffer handles.
    pub const EXEC_GPU_BUFFER: u64 = 4;
    /// `detectd`'s endpoint follows (after the GPU buffer endpoint when both are given):
    /// the program may use the `gpu_detect` system call.
    pub const EXEC_GPU_DETECT: u64 = 8;
    /// To a linuxd instance (ADR-018): caps carry no process; the instance creates the
    /// program's root process itself, so the kernel ends it with the instance.
    pub const EXEC_CREATE: u64 = 16;
    /// The rootfs archive starts this far into its frame, in 512-byte units, in data[3]'s
    /// top 32 bits: the boot ramdisk's frame is handed over as it is, with the archive
    /// inside it, instead of a copy (Frigate's is 1.8 GiB).
    pub const EXEC_ROOTFS_SHIFT: u32 = 32;
    /// The root file system is an archive in the store: data[1] = its bytes, data[3]'s top
    /// 32 bits = its node; no frame is sent for it. linuxd reads each file when it is used.
    pub const EXEC_ROOTFS_STORE: u64 = 32;
    /// The program has no network at all (N12, procd's `linux-declared=1`: no `net`, no
    /// `[[network]]`): the node-wide linuxd does not give it the node's outbound address.
    /// With EXEC (and IMPORT, for a program moving in).
    pub const EXEC_NO_NET: u64 = 64;
    /// The argument a linuxd instance is started with (`ProgramInfo` args): it serves one
    /// program as one principal, with the store, fabric and share capabilities procd
    /// minted for it, and ends when that program has ended.
    pub const INSTANCE_ARG: &str = "instance";
    pub mod gpu_buffer;
    pub mod gpu_detect;
    /// Reply: bytes = one line per Linux process.
    pub const LIST: u64 = 0x101;
    /// Moving a Linux program to another node (One-machine W3). Request: data[0] = kernel
    /// pid of its root process. Linux writes the program and its descendants into a blob and
    /// holds them parked. Reply label 0: data[0] = blob bytes, cap = a Frame holding it;
    /// label 1 bytes = error; label 2 = busy (a thread is running: ask again).
    pub const EXPORT: u64 = 0x102;
    /// Request: data[0] = the kernel pid given to EXPORT, data[1] = 1 commit (end the held
    /// originals: they live on elsewhere) or 0 abort (they run on here).
    pub const EXPORT_END: u64 = 0x103;
    /// Request: data[0] = blob bytes, data[1] = flags (EXEC_NET), data[2] = the program's
    /// badge (procd's, from the services it was started with); caps = [blob Frame,
    /// console, network endpoint (with EXEC_NET)]. A blob whose processes belong to another
    /// principal is refused (the blob comes from the linuxd that exported it). Reply label
    /// 0: data[0] = the root's Linux pid, cap = its process; label 1 bytes = error.
    pub const IMPORT: u64 = 0x104;
    /// A program's networks when it has several (VLAN proposal V4), sent by procd before
    /// its EXEC: data[0] = the process's kernel pid, data[1] = n (1..=6), then per network
    /// four words: IPv4 address, prefix length, gateway (0s for DHCP: asked of netd),
    /// flags (prism-netcfg `route::LISTEN`, `route::INTERNAL`, `route::DHCP`); bytes after them = the
    /// names, NUL separated; caps = the n endpoints, in manifest order. Repeated for more
    /// than six. The first network is also EXEC's network endpoint. Reply label 0.
    pub const NETWORKS: u64 = 0x105;
    /// From procd, before it ends a program (a workload stopped, the machine going down):
    /// the program is asked to stop as Linux asks, with a signal to each of its processes,
    /// which may then save what they hold and exit. data[0] = the kernel pid of its first
    /// process, or 0 for the one program of a linuxd instance; data[1] = the signal (15,
    /// SIGTERM, when 0). Reply label 0: data[0] = 1 when a process was signalled (it has a
    /// handler, or ended by the signal's default), 0 when there was none; procd waits for
    /// the program to end and ends it itself when it has not after its grace period.
    pub const TERMINATE: u64 = 0x107;
    /// To the node-wide linuxd (the host's fallback), before EXEC or IMPORT of a program:
    /// data[0] = the owner's badge (as EXEC's data[4]); caps = [store, fabric, the
    /// program's memory budget, sharefsd (when the program mounts a share)], the services'
    /// badged as that owner by procd, SEND|GRANT only. linuxd charges the owner's
    /// processes and anonymous memory to the budget, not to its own (the node's). linuxd acts as the owner through these and nothing else: it holds no
    /// capability it could mint another owner's from (design note
    /// 2026-11-21-linuxd-instances-default). Only procd's (badge 0). Reply label 0.
    pub const OWNER: u64 = 0x106;
    /// `OWNER` data[1]: the owner's programs declare no store use (N12, procd's
    /// `linux-declared=1`): no store or fabric capability comes, caps = [budget, sharefsd?].
    pub const OWNER_NO_STORE: u64 = 1;
    /// `OWNER` data[1]: only the root file system is read from the store (N12): caps =
    /// [store badged `auth::P_READER`, budget, sharefsd?], no fabric.
    pub const OWNER_ROOTFS_ONLY: u64 = 2;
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
    /// Turn this node off (ACPI S5). No reply; label 1 when the machine cannot be turned off.
    pub const POWEROFF: u64 = 7;
    /// The ZFS pools on the machine's disks (the share service's `share::POOLS` text),
    /// for an admin: disk labels name other machines.
    pub const ZFS_POOLS: u64 = 9;
    /// An admin's word that the host which left a ZFS pool in use is gone: data[0] = the
    /// pool's GUID, data[1] = its newest transaction group, data[2..] = the host name in
    /// its labels, the last two as the admin's page showed them. Who asks is the
    /// capability's badge. Reply 0 and a sentence, or 1 and why not; either way an audit
    /// note (docs/proposals/2026-12-22-zfs-takeover.md).
    pub const ZFS_TAKEOVER: u64 = 10;
    /// From a service of the machine: the kernel on the boot partition was replaced. A
    /// machine whose TPM slot names the kernel seals ahead for the new one (review 4, M5 C).
    pub const BOOT_CHANGED: u64 = 11;
    /// The machine's own settings ([`crate::host`]): bytes = `show`, or `set <name> <value>`
    /// (an empty value removes the line). Only the console's. Reply label 0 bytes = text;
    /// label 1 bytes = why not.
    pub const HOST: u64 = 8;
    /// The node's setup (setup proposal S3, S6), from the webd init starts in setup mode
    /// while the node has no cluster secret: bytes = `state` (reply `blank`, `locked`,
    /// `nodisk <sectors>` or `ready`), `create <key>`, `join <key>` (a blank pool is
    /// formatted encrypted with the key), `unlock <key>` (an encrypted pool), `install` (a
    /// partition table, the ESP and a blank pool on a disk without them). Accepted only
    /// with [`SETUP_BADGE`] and only until the node is set up. Reply label 0 bytes = text;
    /// 1 bytes = error.
    pub const SETUP: u64 = 4;
    /// The badge on the svc capability of setup mode's webd (a person's badges never have
    /// this principal).
    pub const SETUP_BADGE: u64 = 0xFFFF_FFF0_0000_0000;
    /// A key slot (setup proposal S4): bytes = a 32-byte key (derived by authd from a
    /// passkey's PRF output, [`crate::unlock::KEY_CONTEXT`]). Reply label 0 bytes = the
    /// cluster secret sealed under it ([`crate::unlock`]); 1 = error (no secret: a node
    /// without one). Only with [`AUTHD_BADGE`].
    pub const SEAL: u64 = 5;
    /// The badge on authd's svc capability.
    pub const AUTHD_BADGE: u64 = 0xFFFF_FFF1_0000_0000;
    /// Start an optional service init wires (linuxd, sharefsd, gpud, detectd) whose package
    /// is now installed: bytes = name. Reply label 0 bytes = report; 1 bytes = error.
    /// Unbadged callers (pkgd) or an admin.
    pub const START: u64 = 6;
    pub const ROLLBACK_MS: u64 = 5000;
}

/// Block service protocol (`blkd`): the PrismOS partitions of the boot disk. LBAs are
/// relative to the partition. A capability minted with a [`badge`] reaches only the
/// partitions named in it (`casd` holds meta + data, `pkgd` the ESP); an unbadged one (init)
/// reaches all.
pub mod blk {
    /// Reply: data[0] = metadata partition sectors (0 = none), data[1] = disk capacity in
    /// sectors, data[2] = ESP sectors, data[3] = data partition sectors,
    /// data[4] = physical target sectors (0 = absent), data[5] = 1 while staging in RAM.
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
    /// Read the partition table again (after an install). Reply as [`INFO`].
    pub const RESCAN: u64 = 7;
    /// Init only: begin a sparse RAM disk for live setup; physical disk stays untouched.
    pub const STAGE: u64 = 8;
    /// Init only: persist the staged OS and configured store to the physical target.
    pub const INSTALL: u64 = 9;
    /// Several writes in one request, made by the device at once (as many as its queue
    /// takes): data[0] = partition, data[1] = n (at most MAX_VEC), then for each a pair
    /// data[2 + 2i] = lba, data[3 + 2i] = sectors << 32 | sector offset into the frame;
    /// cap[0] = a Frame holding them (physically contiguous, at most MAX_FRAME_SECTORS). The
    /// writes must not overlap; their order on the device is not kept (a FLUSH after them
    /// is the barrier). Reply 0 when all are done; blkd drops its copy of the cap.
    pub const WRITE_VEC: u64 = 10;
    pub const MAX_VEC: usize = 59;
    /// A disk that is not PrismOS's (another system's, or data in a format of its own):
    /// data[0] = its index, from 0. Reply label 0: data[0] = its sectors, data[1] = how
    /// many such disks there are, bytes from data[2] = its model; label 1: no such disk.
    /// Needs `PART_FOREIGN`.
    pub const FOREIGN_INFO: u64 = 11;
    /// Read such a disk: data[0] = index, data[1] = lba, data[2] = sectors (at most
    /// MAX_FRAME_SECTORS), data[3] = byte offset into the frame, cap[0] = a Frame to fill.
    /// Reply 0 ok. Needs `PART_FOREIGN`.
    pub const FOREIGN_READ_FRAME: u64 = 12;
    /// Write such a disk: words and frame as `FOREIGN_READ_FRAME`. Refused unless the
    /// disk is on the machine's **write list** (`FOREIGN_ALLOW`), which is empty until the
    /// machine's owner names a disk; and the caller needs `PART_FOREIGN_WRITE`. A disk
    /// that is not PrismOS's is written by nothing else.
    pub const FOREIGN_WRITE_FRAME: u64 = 13;
    /// Make what was written to such a disk durable: data[0] = index. Same conditions.
    pub const FOREIGN_FLUSH: u64 = 14;
    /// A reply's label to FOREIGN_READ_FRAME, FOREIGN_WRITE_FRAME and FOREIGN_FLUSH: the
    /// disk stopped answering (a USB enclosure that resets, a cable pulled) and is being
    /// waited for; nothing was done. Ask again in a moment: the block service does not
    /// keep every other disk's requests waiting for this one. When the disk's time is up
    /// the answer is a failure (1).
    pub const AWAY: u64 = 2;
    /// Init only (an unbadged capability), on the owner's word: put a foreign disk on the
    /// write list. data[0] = index, data[1] = the GUID of the ZFS pool the disk must
    /// belong to (its label is read and checked: a disk is never listed by position
    /// alone). Reply 0: listed; 1 + reason: not.
    pub const FOREIGN_ALLOW: u64 = 15;
    /// 1 MiB per request.
    pub const MAX_FRAME_SECTORS: usize = 2048;

    /// `sectors` sectors from `lba` lie inside a partition (or disk) of `len` sectors, with
    /// no sum that wraps (review 3, H2: `lba + sectors` wrapped and passed).
    pub fn lba_fits(lba: u64, sectors: usize, len: u64) -> bool {
        sectors != 0 && sectors <= MAX_FRAME_SECTORS && lba.checked_add(sectors as u64).is_some_and(|end| end <= len)
    }

    /// `sectors` sectors from byte `off` lie inside a frame of `frame_bytes`, with no sum
    /// that wraps (review 3, H2: `off + bytes` wrapped and the transfer went below the
    /// frame, into the service's own memory).
    pub fn frame_fits(off: usize, sectors: usize, frame_bytes: usize) -> bool {
        sectors.checked_mul(512).and_then(|bytes| off.checked_add(bytes)).is_some_and(|end| end <= frame_bytes)
    }
    pub const SECTOR: usize = 512;
    /// The CasFS metadata partition (`prism-meta`, `casd`).
    pub const PART_META: u64 = 0;
    /// The EFI system partition, for kernel updates (`pkgd` only).
    pub const PART_ESP: u64 = 1;
    /// The CasFS chunk partition (`prism-data`, `casd`).
    pub const PART_DATA: u64 = 2;
    /// The whole disk, LBAs from its start (unbadged capabilities only: init's installer).
    pub const PART_DISK: u64 = 3;
    /// Not a partition: the right to read the machine's foreign disks (`FOREIGN_*`).
    pub const PART_FOREIGN: u64 = 7;
    /// Not a partition: the right to write the foreign disks that are on the write list.
    pub const PART_FOREIGN_WRITE: u64 = 6;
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

/// The store protocol (`casd`, CasFS proposal Sections 5-9): the node's one storage
/// interface. Everything stored is a **node**: a stable id, its current content (a
/// BLAKE3-addressed object), an owner, **tags** that say what it is and how it is treated, and
/// small **attributes**. A node may have **aliases**, human-readable paths that organise the
/// store as a tree for people and for `linuxd`; nothing else in the system relies on them.
/// Services find what they need by tag ([`INSTALLED`], [`FIND`]): `program:gpu installed`.
///
/// Errors: the reply label is an errno (2 ENOENT, 5 EIO, 17 EEXIST, 20 ENOTDIR, 21 EISDIR,
/// 22 EINVAL, 28 ENOSPC, 39 ENOTEMPTY) and the bytes are the message. Lists of strings in
/// requests and replies are separated by `\n`; pairs by `\0`.
pub mod store {
    /// The modification time a program set on a node (utimensat), from its `posix.mtime`
    /// attribute: "<the time, ms>@<the store's own modified time when it was set, ms>".
    /// None once the store's time has moved on (the node was written again), so a set
    /// time never outlives the contents it described.
    pub fn set_mtime(attr: &[u8], modified: u64) -> Option<u64> {
        let (time, then) = core::str::from_utf8(attr).ok()?.trim().split_once('@')?;
        (then.parse::<u64>().ok()? == modified).then(|| time.parse::<u64>().ok()).flatten()
    }
    /// Request bytes: an alias path, `#<node id>` or `@<object digest prefix>`. Reply:
    /// data[0] = KIND_*, data[1] = id (a folder's carries FOLDER), data[2] = size (a folder:
    /// its entries), data[3] = modified (ms; the `posix.mtime` attribute while it is current,
    /// see `set_mtime`), data[4] = the `posix.mode` attribute (octal
    /// text in the store) as a number, 0 when unset.
    pub const RESOLVE: u64 = 1;
    /// Request: data[0] = id (a folder id with FOLDER). Reply: data[0] = KIND_*, [1] size,
    /// [2] owner, [3] created, [4] modified, [5] changed (ms), [6] chunk average, [7] flags
    /// (STAT_DIGEST, STAT_TRUNCATED); bytes from data[8] = 32-byte digest (zeros when
    /// unknown), then the owner's name, `\0`, tags `\n`-separated, `\0`, aliases
    /// `\n`-separated.
    ///
    /// Every request is answered for the caller, the principal in the capability's badge
    /// (user access U2, spec Section 5.9): a node the caller may not read does not exist for
    /// it (absent from FIND and LIST, ENOENT everywhere else), one it may read but not change
    /// answers EACCES. A path starting with `~` is the caller's home (`/home/<name>`; the root
    /// for the machine).
    pub const STAT: u64 = 2;
    /// Request: data[0] = flags (CREATE_REPLACE), bytes = tags `\0` alias (alias may be
    /// empty). Reply: data[0] = node id.
    pub const CREATE: u64 = 3;
    /// Request: data[0] = node id, data[1] = OPEN_* flags, data[2] = the opening process
    /// (its kernel pid; 0 or absent: not said). Reply: data[0] = handle, data[1] = size.
    /// Handles pin a node: a node deleted while open stays readable. A handle whose
    /// process is said closes when procd reports that process gone (`HOLDER_GONE`), and
    /// counts against that process's workload (`HOLDER`).
    pub const OPEN: u64 = 4;
    /// Request: data[0] = handle (or NODE | node id), data[1] = offset, data[2] = max bytes.
    /// Reply bytes from data[0].
    pub const READ: u64 = 5;
    /// Request: data[0] = handle (or NODE | id), data[1] = offset (u64::MAX appends), bytes
    /// from data[2]. Reply: data[0] = bytes written, data[1] = new size.
    pub const WRITE: u64 = 6;
    /// Request: data[0] = handle (or NODE | id), data[1] = offset, data[2] = bytes,
    /// data[3] = byte offset into the frame, cap[0] = a Frame to fill. Reply: data[0] =
    /// bytes read (short at the end). casd drops its copy of the cap.
    pub const READ_FRAME: u64 = 7;
    /// Request: data[0] = handle (or NODE | id), data[1] = offset (u64::MAX appends),
    /// data[2] = bytes, cap[0] = a Frame holding them. Reply as WRITE.
    pub const WRITE_FRAME: u64 = 8;
    /// Request: data[0] = handle (or NODE | id), data[1] = size.
    pub const TRUNCATE: u64 = 9;
    /// Request: data[0] = handle (or NODE | id). Everything written so far is durable when
    /// it replies.
    pub const FSYNC: u64 = 10;
    /// Request: data[0] = handle. Reply: data[0] = size, data[1] = 1 when the digest is
    /// known; bytes from data[2] = the 32-byte digest. Closing a written handle is a
    /// durability point.
    pub const CLOSE: u64 = 11;
    /// Request: data[0] = node id, bytes = tag. `installed` together with a unique tag
    /// (`program:`, `manifest:`, ...) moves from the node that held it.
    pub const TAG: u64 = 12;
    pub const UNTAG: u64 = 13;
    /// Request: data[0] = node id, bytes = `key\0value`.
    pub const SETATTR: u64 = 14;
    /// Request: data[0] = node id, bytes = key. Reply bytes = value (ENOENT when unset).
    pub const GETATTR: u64 = 15;
    /// Request: data[0] = node id, bytes = key.
    pub const DELATTR: u64 = 16;
    /// Request: data[0] = node id. Reply bytes = `key\0value\0` pairs.
    pub const ATTRS: u64 = 17;
    /// Request: data[0] = 1 when data[1..3] continue a query, data[1] = cursor set,
    /// data[2] = cursor node, data[3] = max ids; bytes = query (`tag key:* -tag`, empty = all).
    /// Reply: data[0] = count, data[1] = 1 when there are more, data[2..4] = the next
    /// cursor, node ids from data[4].
    pub const FIND: u64 = 18;
    /// Request bytes = folder path `\0` the name to list after (empty = from the start).
    /// Reply: data[0] = entries, data[1] = 1 when there are more; bytes from data[2] =
    /// `kind id size name\0` per entry (kind `d` or `f`).
    pub const LIST: u64 = 19;
    /// Request: data[0] = node id, data[1] = 1 to take the alias over from another node,
    /// bytes = path (missing folders are made). Reply: data[0] = the node that lost it, 0.
    pub const ALIAS_SET: u64 = 20;
    /// Request bytes = path. Reply: data[0] = the node it named (the node stays).
    pub const ALIAS_DEL: u64 = 21;
    /// Request: data[0] = 1 to replace, bytes = `from\0to` (an alias or a whole folder).
    /// Reply: data[0] = the node whose alias was replaced, 0.
    pub const ALIAS_MOVE: u64 = 22;
    /// Request bytes = path: an explicit folder (kept when empty).
    pub const MKDIR: u64 = 23;
    /// Request bytes = path of an empty folder.
    pub const RMDIR: u64 = 24;
    /// Request: data[0] = node id. Removes the node with its aliases, tags and history.
    pub const DELETE: u64 = 25;
    /// Request: data[0] = node id. Reply bytes = `seq size time writer digest-hex\n` lines.
    pub const HISTORY: u64 = 26;
    /// Request: data[0] = node id, data[1] = version seq.
    pub const RESTORE: u64 = 27;
    /// Request: data[0] = node id. Reply bytes = the 32-byte content digest (computed when
    /// not yet known).
    pub const DIGEST: u64 = 28;
    /// Request: data[0] = node id. Re-reads and re-hashes the content; EIO on a mismatch.
    pub const VERIFY: u64 = 29;
    /// Reply: data[0] generation, [1] metadata pages used, [2] pages total, [3] chunk
    /// segments used, [4] segments total, [5] segment bytes, [6..11] commits by trigger
    /// (explicit, sync, quiet, pressure, age), [11] intent-log writes, [12] segments the
    /// cleaner emptied, [13] bytes it moved, [14] 1 when the pool is encrypted.
    pub const INFO: u64 = 30;
    /// Request bytes = a unique tag (`program:gpu`). Reply: data[0] = the node holding it
    /// with `installed` (ENOENT when none).
    pub const INSTALLED: u64 = 31;
    /// Run the segment cleaner now: data[0] = segments at most. Reply: data[0] = segments
    /// emptied, data[1] = bytes moved. (casd also cleans one segment per idle tick.)
    pub const CLEAN: u64 = 32;
    /// Snapshots: data[0] = SNAP_*, bytes = `name\0query`. Reply bytes = text: CREATE
    /// `nodes bytes`; LIST `name created nodes bytes\n` lines; SHOW `node size digest\n`
    /// lines; RESTORE `restored unchanged gone`.
    pub const SNAPSHOT: u64 = 33;
    pub const SNAP_CREATE: u64 = 1;
    pub const SNAP_LIST: u64 = 2;
    pub const SNAP_SHOW: u64 = 3;
    pub const SNAP_DROP: u64 = 4;
    pub const SNAP_RESTORE: u64 = 5;
    /// The secret of an encrypted pool: bytes = the secret (empty = none). init sends it as
    /// casd's first message (from the host's fw_cfg `opt/prism/pool-key`); `store unlock`
    /// sends it by hand. A blank pool is formatted encrypted when the message carries a
    /// secret; without one casd formats nothing and waits (setup mode). Reply 0 = serving;
    /// 13 = still locked (wrong secret); [`EBLANK`] = blank partitions, waiting for a
    /// secret; [`ENODISK`] = no PrismOS partitions, waiting for an install.
    pub const UNLOCK: u64 = 34;
    pub const EBLANK: u64 = 2;
    pub const ENODISK: u64 = 19;
    /// The access table, from this node's `authd` (system only): data[0] = offset, data[1]
    /// = total bytes, bytes from data[2] = a piece of the text; the table takes effect when
    /// the last piece arrives. One line per person: `id\tname\tadmin(0|1)\tnames\tread\t
    /// read-deny\twrite\twrite-deny`, lists comma-separated (`names`: the person's own name
    /// and their groups', for `share:<name>`; the others: tags from `allow|deny read|write
    /// tag:<t>` rules, `*` for every node). Then (user access U3) `\tstore\tnodes`: the
    /// person's quota in this store, MiB and nodes, `0` = the store's default (a quarter of
    /// its data partition, 50000 nodes), `u` = unlimited. Reply data[0] = people in the table.
    pub const ACCESS: u64 = 35;
    /// What the caller keeps in this store and may keep: reply data[0] = bytes, [1] = byte
    /// quota (u64::MAX = unlimited), [2] = nodes, [3] = node quota, [4] = open handles.
    /// data[0] = 1 (admins): every owner instead, bytes = `name\tbytes\tnodes\tbyte
    /// quota\tnode quota\n` lines. Quotas count what an owner's nodes hold now (their size,
    /// shared content counted in full for each); a write past one answers EDQUOT (122).
    pub const USAGE: u64 = 36;
    /// Errors the store answers for its limits (U3): over quota, too many open handles,
    /// too many lookups (scans) in a short time.
    pub const EDQUOT: u64 = 122;
    pub const EMFILE: u64 = 24;
    pub const EAGAIN: u64 = 11;

    // Replication (CasFS C7): a node travels between stores as its chunk list; only the
    // chunks the other store lacks travel as bytes (chunk ids are content digests).
    /// Request: data[0] = node, data[1] = first entry. Reply: data[0] = entries, data[1] = 1
    /// when the content is inline (read it instead); bytes = CHUNK_ENTRY-byte entries
    /// (digest, then raw length u32 LE) from the first, as many as fit.
    pub const CHUNKS: u64 = 40;
    /// Request: data[0] = offset, data[1] = most bytes, bytes = chunk digest. Reply bytes.
    pub const CHUNK_READ: u64 = 41;
    /// Request bytes: digests. Reply bytes: one per digest, 1 = this store lacks it.
    pub const SYNC_NEED: u64 = 42;
    /// A chunk arriving in pieces. Request: data[0] = slot (0 = a new one), data[1] = the
    /// chunk's length, data[2] = offset, bytes = piece. Reply data[0] = slot.
    pub const SYNC_CHUNK: u64 = 43;
    /// Request: data[0] = slot, bytes = the digest it must have. The store keeps it.
    pub const SYNC_CHUNK_END: u64 = 44;
    /// A chunk list arriving in pieces. Request: data[0] = slot (0 = new), bytes = entries.
    /// Reply data[0] = slot.
    pub const SYNC_LIST: u64 = 45;
    /// Request: data[0] = node, data[1] = list slot, bytes = the content's digest. The list
    /// becomes the node's content; the previous one is kept as a version.
    pub const SYNC_SET: u64 = 46;
    /// Machine-only: commit all pending store changes (live installation boundary).
    pub const DURABLE: u64 = 47;
    /// Where bytes went since casd started, as `key value` lines (diagnostics: linuxd's
    /// /proc/prism-io, tools/bench_io.py reads it at each case's start and end).
    pub const IO_STATS: u64 = 48;
    /// The caller's home folder: reply data[0] = 1 for a service (`/var/<name>`), 0 for a
    /// person (`/home/<name>`), then the path. ENOENT for a caller that has none (the
    /// machine, a guest). A native program asks at its start (prism-posix).
    pub const HOME: u64 = 49;
    /// Change notices for a folder or a file the caller may see: data[0] = the bits to
    /// signal, bytes = its path, one capability = a notification of the caller's. Reply:
    /// data[0] = the watch. From then on every change at the path, or to an entry of the
    /// folder, that the caller made itself or may read is queued (not what happens further
    /// below, except that an entry folder appears or goes), and the notification is
    /// signalled when the queue stops being empty. A principal holds a bounded number of
    /// watches; one more ends its oldest.
    pub const WATCH: u64 = 50;
    /// Request: data[0] = the watch. Reply: data[0] = notices, data[1] = 1 when some were
    /// dropped since the last read (the queue was full), data[2] = 1 when more are queued;
    /// bytes from data[3] = `kind name ` per notice: `kind` is CHANGE_* bits in decimal,
    /// `name` the entry (empty: the watched path itself). ENOENT: no such watch (ended).
    pub const WATCH_READ: u64 = 51;
    /// Request: data[0] = the watch.
    pub const UNWATCH: u64 = 52;
    /// From procd only (the system principal): the process with kernel pid data[0] has
    /// ended, however it ended. Every handle it opened is closed as by `CLOSE`, and every
    /// watch it made ends. Reply: data[0] = handles closed, data[1] = watches ended.
    pub const HOLDER_GONE: u64 = 53;
    /// From procd only: the process with kernel pid data[0] belongs to the workload
    /// data[1] (an id procd makes up; the processes of one workload, their children
    /// included, share it; the programs of one console session are one workload), which
    /// may have data[2] files open at once (`OPEN_FILES_DEFAULT`, or its manifest's
    /// `open-files`, at most `OPEN_FILES_MAX`). data[3] = the principal it runs as. Sent
    /// when a process is started; `HOLDER_GONE` ends it.
    pub const HOLDER: u64 = 54;
    /// Open files a workload may have at once unless its manifest says (`open-files`).
    pub const OPEN_FILES_DEFAULT: u64 = 1024;
    /// The most a manifest may ask for, and what one person's workloads may have open
    /// together. Past a workload's limit `OPEN` answers EMFILE, past the person's ENFILE.
    pub const OPEN_FILES_MAX: u64 = 4096;
    pub const ENFILE: u64 = 23;
    /// From procd only: the process with kernel pid data[1], which the one with pid
    /// data[0] started (a fork, a spawned child, the program it became), holds with it
    /// the handles in bytes at 2 (each 8 bytes, little-endian) that data[0] holds. Reply
    /// data[0] = how many. A shared handle stays open until its last holder has closed
    /// it or ended, counts once (in the workload of the process that opened it), and its
    /// descriptors have one position (`POS`).
    pub const SHARE: u64 = 55;
    /// data[0] = a handle the caller (kernel pid data[1]) holds and is sending to another
    /// process over a socket. It is held for the receiver until that one says `JOIN`, or
    /// until the sender ends.
    pub const LEND: u64 = 56;
    /// data[0] = a handle received over a socket, data[1] = the caller's kernel pid: the
    /// caller holds it now. ESTALE: nothing of it was on its way (open the node instead).
    pub const JOIN: u64 = 57;
    /// The position of a handle whose descriptors share one. data[0] = handle, data[1] =
    /// 0 read it, 1 set it to data[2], 2 add data[2] to it. Reply data[0] = the position
    /// (for 2: what it was before).
    pub const POS: u64 = 58;
    pub const CHANGE_CREATED: u64 = 1;
    pub const CHANGE_REMOVED: u64 = 2;
    /// Content written or cut.
    pub const CHANGE_MODIFIED: u64 = 4;
    /// An attribute set or removed.
    pub const CHANGE_ATTR: u64 = 8;
    /// Renamed away, renamed to this name (a rename gives both, in this order).
    pub const CHANGE_MOVED_FROM: u64 = 16;
    pub const CHANGE_MOVED_TO: u64 = 32;
    /// A handle that wrote was closed.
    pub const CHANGE_CLOSED: u64 = 64;
    /// The entry is a folder.
    pub const CHANGE_FOLDER: u64 = 128;
    pub const CHUNK_ENTRY: usize = 36;
    /// `casd`'s own timer thread: run the commit heuristic. Reply data[0] = milliseconds
    /// until the next check (u64::MAX = nothing dirty).
    pub const TICK: u64 = 0x7f00;

    pub const KIND_NODE: u64 = 1;
    pub const KIND_FOLDER: u64 = 2;
    /// Folder ids carry this bit wherever node ids and folder ids meet (RESOLVE, LIST).
    pub const FOLDER: u64 = 1 << 62;
    /// In a handle word: address the node directly, without a handle (`linuxd`'s fds).
    pub const NODE: u64 = 1 << 63;
    /// In STAT's id word: the node behind this open handle (also after it was deleted).
    pub const HANDLE: u64 = 1 << 61;
    pub const CREATE_REPLACE: u64 = 1;
    pub const OPEN_WRITE: u64 = 1;
    pub const OPEN_TRUNC: u64 = 2;
    pub const OPEN_APPEND: u64 = 4;
    pub const OPEN_SYNC: u64 = 8;
    pub const STAT_DIGEST: u64 = 1;
    /// The tags or aliases did not fit in the reply.
    pub const STAT_TRUNCATED: u64 = 2;
    /// Largest payload per READ/WRITE (three header words). Every request and reply of the
    /// store fits a fabric proxy (`fabric::MAX_PROXY_WORDS`), so another node's store answers
    /// the same protocol.
    pub const MAX_BYTES: usize = (super::fabric::MAX_PROXY_WORDS - 3) * 8;
    /// Most ids per FIND reply.
    pub const FIND_MAX: usize = super::fabric::MAX_PROXY_WORDS - 4;
    /// Bytes a reply may carry after `words` header words.
    pub const fn room(words: usize) -> usize {
        (super::fabric::MAX_PROXY_WORDS - 1 - words) * 8
    }

    /// Tag prefixes that name what a node is; together with `installed` each is held by one
    /// node (casd enforces it, `casfs::pool::UNIQUE_KINDS`).
    pub const IDENTITY_PREFIXES: &[&str] = &["program:", "manifest:", "firmware:", "cuda:", "rootfs:", "ui:", "package:", "doc:"];

    /// Tags the machine trusts when it looks things up (packages, accounts, the policy,
    /// workloads, placement history, backups): only the machine and admins may set or
    /// remove them, so a person cannot make a node the system would take for its own.
    pub const MACHINE_TAGS: &[&str] = &[
        "installed", "ramdisk", "archive", "principal", "policy", "audit", "audit-archive", "workload", "placement-history", "backup", "backup-copy",
        "route", "cluster-config", "cluster-ca", "cluster-ca-key", "web-cert", "web-key", "acme-config", "key-slots",
    ];
    pub const MACHINE_TAG_PREFIXES: &[&str] = &["origin:", "version:", "principal:", "audit:", "workload:", "history-of:", "backup-of:", "backup-alias:"];

    pub fn machine_tag(t: &str) -> bool {
        MACHINE_TAGS.contains(&t) || MACHINE_TAG_PREFIXES.iter().chain(IDENTITY_PREFIXES).any(|p| t.starts_with(p))
    }

    /// The machine's own files (a program, manifest, firmware, CUDA kernel, Linux root file
    /// system, web interface file, package or document): readable by everyone.
    pub fn system_file<S: AsRef<str>>(tags: &[S]) -> bool {
        tags.iter().any(|t| IDENTITY_PREFIXES.iter().any(|p| t.as_ref().starts_with(p)))
    }

    // --- what the web interface hides until "Show system files" -----------------------------
    //
    // The one rule the file browsers (Files and Tags panes) use; webd marks each row with it
    // and the interface filters on that mark. Hiding is presentation only: a hidden entry is
    // still read, listed and downloaded under the store's normal permissions.
    //
    // * A system tag is a machine tag (`machine_tag`: identity prefixes such as `program:`,
    //   `ui:`, `rootfs:`, `package:`; `installed`, `ramdisk`, `principal`, `version:` and the
    //   rest only the machine and admins may set) or a Linux file-system tag (`linux`,
    //   `linux:<program>`).
    // * A file is a system file when it carries a machine tag, when its owner is the machine
    //   (`system`: the system and console principals), or when it is a Linux program's file
    //   that has no path (an internal blob of linuxd's file system).
    // * A folder is a system folder when it is, or is under, one of `SYSTEM_FOLDERS`: where
    //   the machine files programs, libraries, firmware, the web interface and Linux root
    //   file systems (`identity`), service homes (`/var/<service>`) and backups.

    /// Folders that hold the machine's files (and everything below them).
    pub const SYSTEM_FOLDERS: &[&str] = &["/bin", "/lib", "/etc", "/var", "/backups"];

    /// A tag the file browsers hide until asked (see the rule above).
    pub fn system_tag(t: &str) -> bool {
        machine_tag(t) || t == "linux" || t.starts_with("linux:")
    }

    /// A file the file browsers hide until asked: its tags, its owner's name and whether
    /// it has a path (an alias).
    pub fn hidden_file<S: AsRef<str>>(tags: &[S], owner: &str, has_path: bool) -> bool {
        tags.iter().any(|t| machine_tag(t.as_ref())) || owner == "system" || (!has_path && tags.iter().any(|t| t.as_ref() == "linux"))
    }

    /// A folder (absolute path) the file browsers hide until asked.
    pub fn system_folder(path: &str) -> bool {
        let p = path.trim_end_matches('/');
        SYSTEM_FOLDERS.iter().any(|f| p == *f || p.strip_prefix(f).is_some_and(|rest| rest.starts_with('/')))
    }

    /// Sharing tags: `public` (everyone may read), `shared` (every person may read and
    /// write), `share:<name>` (that person, or that group's members, may read and write).
    pub const PUBLIC: &str = "public";
    pub const SHARED: &str = "shared";
    pub const SHARE_PREFIX: &str = "share:";

    /// What a file of the boot image or of a package is, by its name in the archive:
    /// (identity tag prefix, the name after it, the folder its alias goes in). The identity
    /// tag is how everything finds the file (`program:gpu`, `manifest:gpu`,
    /// `firmware:gsp-535.113.01.bin`, `cuda:llama.cubin`, `rootfs:nginx-rootfs.tar`,
    /// `ui:app.wasm`); the alias is only where people see it.
    pub fn identity(fname: &str) -> (&'static str, &str, &'static str) {
        if let Some(f) = fname.strip_prefix("fw/") {
            ("firmware:", f, "/lib/firmware")
        } else if let Some(f) = fname.strip_prefix("cuda/") {
            ("cuda:", f, "/lib/cuda")
        } else if let Some(f) = fname.strip_prefix("ui/") {
            ("ui:", f, "/lib/ui")
        } else if let Some(f) = fname.strip_prefix("doc/") {
            // Documents are found by tag (`store cat readme`), not by path: no folder.
            ("doc:", f, "")
        } else if let Some(stem) = fname.strip_suffix(".manifest.toml") {
            ("manifest:", stem, "/etc/manifests")
        } else if fname.ends_with("-rootfs.tar") {
            ("rootfs:", fname, "/lib/linux")
        } else {
            ("program:", fname, "/bin")
        }
    }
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
    /// A channel on the video decoder engine with its decoder object (the first step of GPU
    /// video decode; nothing is decoded). Same paging as BIOS: the text is the report.
    pub const NVDEC: u64 = 16;
    /// A video decode session: the buffers an H.264 stream's pictures are decoded into, kept
    /// from one picture to the next. Reply label 0: data[0] = the session. Label 1:
    /// bytes = error.
    pub const NVDEC_OPEN: u64 = 18;
    /// Decode one picture from the record its client made of it (`prism_h264::wire`: the
    /// client parses the stream with `prism_h264::client`; gpud checks the record and parses
    /// nothing, audit F8). Request: data[0] = session, [1] = the record's bytes, [2] = byte
    /// offset of the picture in the frame, [3] and [4] = the width and height to scale it to
    /// (even; 0 and 0: as displayed), [5] = 1 if the picture is wanted; cap[0] = a Frame with
    /// the record at byte 0. Reply label 0: data[0] = 1 (a picture was decoded), [1] and [2]
    /// = the displayed size, [3] = microseconds the card took, [4] and [5] = the size written
    /// at the offset as planar 4:2:0 (Y, U, V; 0: nothing), [6] = macroblocks in error.
    /// Label 1: bytes = error (a record refused, or the decode failed); the client then
    /// waits for the stream's next IDR picture (`client::Stream::failed`).
    pub const NVDEC_PICTURE: u64 = 19;
    /// Request: data[0] = session. Its buffers serve the next stream of that size.
    pub const NVDEC_CLOSE: u64 = 20;
    pub const LAUNCH_ENTRY: usize = 128;
    /// Flags in the high bits of an entry's parameter count. NO_WAIT: the next launch may
    /// start before this one has finished (the client says they do not depend on each
    /// other). KEEP_CACHES: the launch does not invalidate the shader, texture and constant
    /// caches (for launches after the first of a list that loads no new kernel).
    pub const LAUNCH_NO_WAIT: u32 = 1 << 31;
    pub const LAUNCH_KEEP_CACHES: u32 = 1 << 30;
    pub const LAUNCH_MAX_PARAMS: usize = 12;
    pub const MAX_BYTES: usize = 400;
    /// Restricted native buffer broker. Only an unbadged, privileged GPU endpoint
    /// may BIND. The returned endpoint has an immutable context badge and no DERIVE.
    /// This protocol does not implement CUDA, NVDEC, NVENC or kernel submission.
    pub mod buffer {
        /// cap[0] = live Process. Reply cap[0] is scoped (a context of one owner). On a
        /// permit (a capability badged `permit(..)`: what procd gives linuxd for a Linux
        /// program and a native component with `gpu-buffer`) the owner is the principal of
        /// the permit's badge and data[0] is not used; only BIND is served on a permit.
        /// On gpud's unbadged endpoint (raw GPU access: detectd, `gpu` programs, which the
        /// machine trusts) data[0] names the owner principal.
        pub const BIND: u64 = 32;
        /// The badge bit of a permit; the rest is the program's badge (`auth::program_badge`).
        /// Context badges (gpud's own) never have it.
        pub const PERMIT: u64 = 1 << 63;
        pub const fn permit(program_badge: u64) -> u64 {
            PERMIT | program_badge
        }
        /// The badge bit of a `gpu` program's capability (raw device access, granted by
        /// `use service:gpu`); the rest is its program badge. gpud serves the device's
        /// requests on it, and BIND for that principal only (data[0] is not used). The
        /// unbadged endpoint (detectd) serves the device's requests and never BIND: gpud
        /// takes no owner from a request.
        pub const RAW: u64 = 1 << 62;
        pub const fn raw(program_badge: u64) -> u64 {
            RAW | program_badge
        }
        /// Reply data: version, device count, owner principal, owner bytes in use,
        /// owner limit, retained pool limit, broker healthy, context generation.
        /// No GPU addresses.
        pub const INFO: u64 = 33;
        /// data[0] = bytes. Reply data[0] = opaque buffer handle, data[1] = bytes.
        pub const ALLOC: u64 = 34;
        /// data[0] = buffer handle. Interior addresses and other contexts are rejected.
        pub const FREE: u64 = 35;
        /// data = [handle, GPU-buffer byte offset, length, host-frame byte offset];
        /// cap[0] = Frame. Transfers finish before reply; reply data[0] = microseconds.
        pub const UPLOAD: u64 = 36;
        pub const DOWNLOAD: u64 = 37;
        /// Reclaim this context. Its stale endpoint and handles remain invalid.
        pub const CLOSE: u64 = 38;
        /// data = [handle, offset, length]; validate without exposing the GPU address.
        pub const CHECK_RANGE: u64 = 39;
        pub const VERSION: u64 = 1;
        pub const OWNER_LIMIT: u64 = 256 << 20;
        pub const POOL_LIMIT: u64 = 512 << 20;
        pub const MAX_TRANSFER: u64 = 16 << 20;
    }
}

/// Object detection service (`detectd`, docs/frigate-gpu.md): one model on the node's GPU.
/// Reply label 0 is success; any other label is a Linux errno with bytes saying why
/// (ENODEV: no GPU, or no model tagged `model onnx detector` in the store).
pub mod detect {
    /// Reply: data[0] = VERSION, [1] = input bytes (a frame, [H][W][C], one byte per
    /// value), [2] = byte offset of the output in a DETECT frame (the first page after the
    /// input), [3] = output bytes (little-endian f32, ONNX's order), [4..8] = the model's
    /// input shape [1, C, H, W], [8..12] = the output's shape, zero padded.
    pub const INFO: u64 = 1;
    /// Request: cap[0] = a Frame holding the input at byte 0, large enough for the output
    /// at its offset. The output is there when the reply arrives; data[0] = microseconds
    /// the card took.
    pub const DETECT: u64 = 2;
    /// Video decode on the card for the caller's own H.264 streams, a session per stream
    /// (`gpu::NVDEC_OPEN`, `NVDEC_PICTURE`, `NVDEC_CLOSE`, with the same requests and
    /// replies, except that an error is label = errno with the reason as bytes). No model
    /// is needed for it.
    pub const DECODE_OPEN: u64 = 3;
    pub const DECODE: u64 = 4;
    pub const DECODE_CLOSE: u64 = 5;
    /// Pictures left for another program of the same owner (the native recorder decodes a
    /// camera's detect stream; Frigate, a Linux program, takes the pictures): one picture
    /// per name, the latest. The owner is always the principal of the caller's capability's
    /// badge: procd gives every program (and every Linux program's linuxd) a capability
    /// badged with the program's principal, a program of the system principal one badged
    /// `auth::SYSTEM_PROGRAM`. A capability with no badge has no owner and is refused
    /// (EPERM). data[0] is not used (it once named the owner).
    /// Request: data[0] = 0, [1] = byte offset of the picture in the frame, [2] and [3] =
    /// its width and height (even); bytes = the name (PICTURE_NAME_MAX at most; letters,
    /// digits, `_`, `-`, `.`); cap[0] = a Frame holding the picture as planar 4:2:0, width *
    /// height * 3 / 2 bytes. Reply label 0: data[0] = its sequence number.
    pub const PICTURE_PUT: u64 = 6;
    /// Request: data[0] = 0, [1] = the sequence number the caller has (0: none), [2] =
    /// bytes the frame may take from byte 0; bytes = the name; cap[0] = a Frame.
    /// Reply label 0: data[0] = the latest picture's sequence number (0: none under that
    /// name), [1] = 1 if it is newer than the caller's and was written, [2] and [3] = its
    /// width and height, [4] = milliseconds since it was put.
    pub const PICTURE_GET: u64 = 7;
    pub const PICTURE_NAME_MAX: usize = 64;
    /// Pictures kept per owner, and the largest one.
    pub const PICTURES_PER_OWNER: usize = 16;
    pub const PICTURE_MAX_BYTES: usize = 8 << 20;
    /// Bytes of pictures kept per owner, and pictures and bytes kept in all (detectd's own
    /// memory, charged to nobody else: bounded so no owner, or many, can exhaust it).
    pub const PICTURE_BYTES_PER_OWNER: usize = 48 << 20;
    pub const PICTURES_TOTAL: usize = 64;
    pub const PICTURE_BYTES_TOTAL: usize = 128 << 20;
    /// A picture not put again for this long goes (its owner's programs ended, or stopped).
    pub const PICTURE_MAX_AGE_MS: u64 = 60_000;
    pub const VERSION: u64 = 1;
    pub const MAX_BYTES: usize = 200;
    /// The largest frame a client makes for one request.
    pub const MAX_FRAME: usize = 64 << 20;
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
    /// Reply bytes: repository address and the installed set.
    pub const INFO: u64 = 7;
    /// Reply bytes: `kernel <version>` of the kernel file on the ESP, or `unknown`.
    pub const KERNEL_INFO: u64 = 9;
    /// Request bytes: package name. Reinstalls the previous version kept in the store (or
    /// the boot image's copy when there is none) and restarts it if it is a service.
    /// Reply label 0 bytes = what happened; 1 = error.
    pub const ROLLBACK: u64 = 10;
    /// Apply an install manifest (minimal-base proposal Section 3) now: bytes = its store
    /// path. Reply label 0 bytes = what was done; 1 = error. An admin's.
    pub const APPLY: u64 = 11;
    /// Reply bytes: one line per package group (`prism_install::packages`) `name state deps`,
    /// state `installed`, `bundled` (all of it on the boot media) or `missing`; deps
    /// comma-separated or `-`.
    pub const GROUPS: u64 = 12;
    /// From init only (unbadged), once at boot: the host's install manifest (fw_cfg
    /// `opt/prism/install`): data[0] = length, one Frame cap holding it; no cap = the host
    /// gave none. pkgd then applies it, or else the boot media's `etc/install.toml`.
    pub const HOST_INSTALL: u64 = 13;
}

/// Fabric service protocol (`fabricd`, spec Section 3.5).
pub mod fabric {
    /// The services' own fabric capabilities (init's grants): the system's principal with a
    /// session of this range, so a service that registers a name is known by its badge and
    /// no other holder can take the name over (audit 2026-11-21, N8). Their other calls are
    /// the machine's as before (principal 0).
    pub const SERVICE_SESSION: u32 = 0x8000_0000;
    pub const fn service(id: u32) -> u64 {
        crate::auth::badge(crate::auth::P_SYSTEM, SERVICE_SESSION | id)
    }
    /// Services that register a name of their own (`REGISTER`): id 0 registers none.
    pub const REGISTRANT_AUTH: u32 = 1;
    pub const REGISTRANT_PKGD: u32 = 2;
    /// A badge that may register a name: init's (0, and procd's) or a registrant's.
    pub const fn may_register(badge: u64) -> bool {
        badge == 0 || (crate::auth::principal_of(badge) == crate::auth::P_SYSTEM && badge as u32 & SERVICE_SESSION != 0 && badge as u32 & !SERVICE_SESSION != 0)
    }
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
    /// The cluster secret: bytes = the secret (empty = none). init sends it right after
    /// starting fabricd; with a secret every datagram is sealed (fabricd `seal.rs`). Accepted
    /// while no secret is set (so it cannot be replaced or removed); reply 0 ok, 1 refused.
    pub const SET_KEY: u64 = 10;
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
    /// Request: bytes = `program\0args\0console_ref\0node_hint\0[as\0]` where `node_hint` is a
    /// node name, `*` for any, or empty for the launching node, and `as` (decimal) is the
    /// session badge (`auth::badge`) of the person to run it as: honoured only from a caller
    /// whose own badge is `system` or `console` (the login services: webd, the shell); anyone
    /// else's programs run as the caller. Reply label 0: data[0] = pid,
    /// data[1] = RUN_WORKLOAD when the program is a workload (then the machine starts it, the
    /// pid is 0 and the bytes say so), bytes from data[2] = the node the first component
    /// landed on; label 1: bytes = error text.
    pub const RUN: u64 = 1;
    pub const RUN_WORKLOAD: u64 = 1;
    /// Internal, node to node: start one component here. bytes =
    /// `binary\0args\0console_ref\0program\0component\0reason\0`. Reply label 0: data[0] = pid.
    pub const SPAWN: u64 = 2;
    /// Reply: data[0] = n; per process 4 words: pid, state (0 running, 1 exited, 2 killed),
    /// threads, cpu_ms; bytes = `program/component\0reason\0user\0` per process.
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
    /// Node to node. data[0] = transfer id. Reply label 0: data[0] = new pid; label 1 bytes =
    /// error (the import failed: the source keeps the process); label 2 = still importing.
    /// Asking again for a finished transfer gives the same answer.
    pub const MIGRATE_END: u64 = 10;
    /// Node to node, after MIGRATE_END went unanswered: data[0] = transfer id. Reply as
    /// MIGRATE_END (label 2 also while the transfer is still arriving).
    pub const MIGRATE_DONE: u64 = 15;
    /// Request: data[0] = pid (local). Reply label 0: data[0] = STATE_*, bytes from data[1] =
    /// its label (`program` or `program/component`); label 1 = unknown.
    pub const STATE: u64 = 11;
    /// Request: bytes = workload name. The machine stops it (and does not restart it until
    /// `run` again). Reply label 0 bytes = what happened; label 1 = error.
    pub const STOP: u64 = 12;
    /// Reply bytes: one line per workload
    /// `name\tstate\tnode:pid\trestarts\tprogram\taddress` (address empty without a network).
    pub const WORKLOADS: u64 = 13;
    /// Request: bytes = `target\0node\0` where target is a workload name or `node:pid`;
    /// node empty = the best other node. The process moves live (memory, threads; its
    /// connections are reset). Reply label 0 bytes = report; label 1 = error. A process on
    /// another node is moved by that node in the background (the reply says it started):
    /// waiting for it here would block this procd while the destination calls it.
    pub const MOVE: u64 = 14;
    /// Request: bytes = workload name. Reply bytes: its placement history, one line per
    /// node it ran on (One-machine W4).
    pub const HISTORY: u64 = 16;
    /// The machine's networks (VLAN proposal V3), admins only: bytes = `define <name> vlan
    /// <id>`, `undefine <name>` or `networks`. Reply label 0: bytes = what happened (or the
    /// list); label 1: bytes = error.
    pub const NETWORKS: u64 = 17;
    /// `share define|undefine|shares` (the shares proposal, D2): bytes = the line; admins
    /// only. Reply label 0 bytes = text, label 1 bytes = error.
    pub const SHARES: u64 = 18;
    /// From init (badge 0) after netd restarted: procd brings up again, under the ids they
    /// had, the interfaces of the processes it runs (net::VIF_RESTORE). Reply label 0:
    /// data[0] = interfaces restored, data[1] = refused.
    pub const NET_RESTARTED: u64 = 19;
    /// From init, before the machine restarts or turns off: every program procd started
    /// here is ended, and none is started until the machine is up again. What is to run
    /// is not changed: the workloads start again at the next start (or, in a cluster, on
    /// another node now). Machine-only. Reply label 0: data[0] = programs ended.
    pub const SHUTDOWN: u64 = 20;
    pub const STATE_MOVED: u64 = 3;
    pub const STATE_RUNNING: u64 = 0;
    pub const STATE_EXITED: u64 = 1;
    pub const STATE_KILLED: u64 = 2;
}

/// Console service protocol (user space, but shared by every client).
/// Remote shares (`sharefsd`, cloud-store proposal Section 3): SMB2/3 trees served to
/// Linux programs through a small path-based file interface. Every reply is label 0 on
/// success; label 1 carries a Linux errno in data[0].
pub mod share {
    /// bytes "server/share" (server: dotted IPv4). Reply: data[0] = tree.
    pub const CONNECT: u64 = 1;
    /// data[0] = tree, bytes path (share-relative, forward slashes). Reply: data[0] = is
    /// directory, data[1] = size, data[2] = modified (Unix seconds), data[3] = attributes.
    pub const STAT: u64 = 2;
    /// data[0] = tree, data[1] = OPEN_* flags, bytes path. Reply: data[0] = handle,
    /// data[1] = size, data[2] = is directory.
    pub const OPEN: u64 = 3;
    /// data[0] = handle.
    pub const CLOSE: u64 = 4;
    /// data[0] = handle, data[1] = offset, data[2] = bytes (at most MAX_BYTES). Reply:
    /// bytes from data[0] (fewer at the end of the file).
    pub const READ: u64 = 5;
    /// data[0] = handle, data[1] = offset, data[2] = bytes, data[3] = byte offset into the
    /// frame, cap[0] = a Frame to fill. Reply: data[0] = bytes read.
    pub const READ_FRAME: u64 = 6;
    /// data[0] = handle, data[1] = offset, bytes from data[2]. Reply: data[0] = written.
    pub const WRITE: u64 = 7;
    /// data[0] = handle, data[1] = offset, data[2] = bytes, data[3] = byte offset into the
    /// frame, cap[0] = the Frame holding them. Reply: data[0] = written.
    pub const WRITE_FRAME: u64 = 8;
    /// data[0] = tree, data[1] = index to start at (0 first), bytes path. Reply: data[0] =
    /// index to continue at (0 = the listing is complete), bytes from data[1]: one entry
    /// per line, "d|f size modified name".
    pub const READDIR: u64 = 9;
    /// data[0] = handle, data[1] = size.
    pub const TRUNCATE: u64 = 10;
    /// data[0] = tree, data[1] = 1 for a directory, bytes path.
    pub const UNLINK: u64 = 11;
    /// data[0] = tree, bytes path.
    pub const MKDIR: u64 = 12;
    /// data[0] = tree, bytes "from\0to".
    pub const RENAME: u64 = 13;
    /// data[0] = handle. Reply as STAT.
    pub const FSTAT: u64 = 14;
    /// data[0] = handle.
    pub const FLUSH: u64 = 15;
    /// From init, once: bytes = the host's share credentials, one `server/share user
    /// password` per line (`user` may be `DOMAIN\user`). A mount that names no user
    /// connects with the matching line. Reply 0 = taken, 1 = refused (already set).
    pub const CREDENTIALS: u64 = 16;
    /// data[0] = tree, bytes path (any directory or file of the share); or data[0] = 0,
    /// data[1] = an open handle (fstatfs). Reply: data[0] = total bytes, data[1] = bytes
    /// free to this user, data[2] = bytes free (the volume's, from the server).
    pub const STATFS: u64 = 17;
    /// From procd (badge 0) before it starts a program that declares a share: data[0] =
    /// the program's badge, data[1] = 1 when it may write, bytes "name\0server/share\0
    /// folder,folder\0credential\0mounts\0node" (from the share record; credential may be
    /// empty; mounts: the component's `label=path` mounts inside this share, `;`
    /// separated, for MOUNT; node: this node's name, in which the share service holds a
    /// ZFS pool it writes). The program then CONNECTs to `@name` and sees only those
    /// folders. Reply 0.
    pub const GRANT: u64 = 18;
    /// A native program's mount by its label (the manifest's `mounts = ["spool=share:
    /// <record>/<path>"]`, checked by procd): bytes = label. Reply: data[0] = tree (the
    /// record's view, as CONNECT `@record` gives), bytes from data[1] = the path inside it.
    pub const MOUNT: u64 = 19;
    /// From init (badge 0), before the machine restarts or turns off: what is written to
    /// ZFS pools is committed and the pools are handed back (exported), so that another
    /// system imports them without being forced. Their mounts answer nothing after it.
    /// Reply 0, data[0] = pools handed back.
    pub const QUIESCE: u64 = 20;
    /// From the share service's own timer thread (badge 0), every second: ZFS mounts
    /// whose oldest uncommitted change is older than the commit interval commit.
    pub const TICK: u64 = 21;
    /// From init (badge 0), on the owner's word that a host which left a ZFS pool in use
    /// (not exported) is gone (docs/proposals/2026-12-22-zfs-takeover.md): data[0] = the
    /// pool's GUID, data[1] = its newest transaction group and data[3..] = the host name in
    /// its labels, both as the owner saw them; data[2] = `TAKEOVER_NOW` (an admin's
    /// request: taken at once, or refused) or `TAKEOVER_AT_MOUNT` (a hypervisor's word at
    /// start: kept in memory for the pool's next mount, and not for long). The pool is
    /// taken only if it is still as it was seen and its newest transaction group does not
    /// move while the share service looks: its intent logs are replayed and it is this
    /// machine's. Nothing on the disks can tell whether an idle host still has the pool:
    /// the owner says it has not. Reply 0 and a sentence, or 1 and why not.
    pub const TAKEOVER: u64 = 22;
    pub const TAKEOVER_NOW: u64 = 0;
    pub const TAKEOVER_AT_MOUNT: u64 = 1;
    /// From init (badge 0): the ZFS pools on the machine's disks, text, a line each: name,
    /// GUID (hex), the host name in its labels, its newest transaction group, when that
    /// was written (seconds since 1970), `exported`, `ours` or `in-use`, and how this machine
    /// has it mounted (`-`, `read-only` or `writable`), tab separated.
    pub const POOLS: u64 = 23;
    /// CONNECT to a declared share: bytes "@<record name>" (needs a GRANT for the caller).
    pub const DECLARED: char = '@';

    pub const OPEN_WRITE: u64 = 1;
    pub const OPEN_CREATE: u64 = 2;
    pub const OPEN_TRUNC: u64 = 4;
    pub const OPEN_EXCL: u64 = 8;
    pub const OPEN_DIRECTORY: u64 = 16;
    /// Payload bytes per READ/WRITE/READDIR reply.
    pub const MAX_BYTES: usize = (super::IPC_DATA_WORDS - 2) * 8;
    pub const PORT: u16 = 445;
}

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

/// Accounts, sessions, policy and the audit trail (`authd`, spec Section 5.9).
///
/// Who is asking is the **badge** on the capability a request arrives through. procd mints
/// every service capability a program receives with its owner's badge, so a service knows
/// the person behind a request without a lookup by name, and a program cannot change it
/// (it holds no `DERIVE`). A badge is `(principal << 32) | session`:
///
/// - principal 0 is `system`: every unbadged capability init hands to the services, and
///   the workloads the machine runs; principal 1 is `console`, whoever is at a node's
///   serial line; 2 is `node`, a request from another node that carried no identity; ids
///   from 16 are people and groups (`P_FIRST`).
/// - the session is `(node tag << 16) | n`: the low 16 bits of the fabric id of the node
///   whose `authd` issued it, so any node can confirm it with that one (`auth@<node>`).
///   Session 0 means "no login": the implicit principals have none.
pub mod auth {
    pub const P_SYSTEM: u32 = 0;
    pub const P_CONSOLE: u32 = 1;
    pub const P_NODE: u32 = 2;
    /// A reader of root file systems (N12): no account, so casd's Guest (public and system
    /// files only: a `rootfs:` archive, never anyone's data, no writes). procd badges with
    /// it the store capability of a Linux program whose root file system is in the store
    /// but whose manifest declares no store use.
    pub const P_READER: u32 = 3;
    /// First id of a person or group.
    pub const P_FIRST: u32 = 16;

    pub const fn badge(principal: u32, session: u32) -> u64 {
        ((principal as u64) << 32) | session as u64
    }
    pub const fn principal_of(badge: u64) -> u32 {
        (badge >> 32) as u32
    }
    pub const fn session_of(badge: u64) -> u32 {
        badge as u32
    }
    /// The node tag in a session id.
    pub const fn session_node(session: u32) -> u16 {
        (session >> 16) as u16
    }
    /// The badge a program of the system principal (a `machine = true` workload, a program
    /// the system starts) gets from procd for the services that key their state by badge
    /// (detectd's pictures, sharefsd's trees): the system's principal, but not badge 0, which
    /// only the bare capability carries (init, procd and linuxd hold those) and which those
    /// services reserve for their trusted callers.
    pub const SYSTEM_PROGRAM: u64 = badge(P_SYSTEM, 1);
    /// The badge of the shell's procd capability (init): the console, as the one login
    /// service at the console. procd runs a program as someone else (RUN's `as_badge`) only
    /// for this badge and for webd (the machine's own, badge 0); the programs typed there
    /// get the console's ordinary badge, so they cannot do the same.
    pub const SHELL: u64 = badge(P_CONSOLE, u32::MAX);
    /// The badge a program's capability for such a service carries: its own, or
    /// SYSTEM_PROGRAM for the system principal's (never 0).
    pub const fn program_badge(badge: u64) -> u64 {
        if badge == 0 { SYSTEM_PROGRAM } else { badge }
    }

    /// `system` and `console` act for the machine (and may run programs as someone else).
    pub const fn is_machine(badge: u64) -> bool {
        matches!(principal_of(badge), P_SYSTEM | P_CONSOLE)
    }

    /// Request bytes = `name\ntoken\nhow` (how: `web`, `console`). Reply label 0: data[0] =
    /// session badge, bytes = the session secret (for a cookie); label 1: bytes = why not.
    pub const LOGIN: u64 = 1;
    /// Request bytes = a session secret. Scoped by caller: svc:gate = signin, machine = admin.
    /// Reply label 0: data[0] = badge, bytes = name; other clients cannot replay a secret.
    pub const SESSION: u64 = 2;
    /// Request data[0] = badge. Ends an owned session and its descendants.
    pub const LOGOUT: u64 = 3;
    /// Request data[0] = badge, bytes = `verb what` (verbs `run`, `use`, `read`, `write`,
    /// `share`, `admin`). Reply label 0: bytes = the principal's name; label 1: bytes = why.
    /// Every decision on `run`, `use` and `admin`, and every refusal, goes to the audit trail.
    pub const CHECK: u64 = 4;
    /// Request data[0] = badge (0: the caller's own). Reply label 0: data[0] = principal id,
    /// bytes = `name\ttag,tag,...`; label 1: no such session.
    pub const WHOAMI: u64 = 5;
    /// Account management (`user` command), admin only: bytes = the command line.
    /// Reply label 0: bytes = text.
    pub const USER: u64 = 6;
    /// Policy management (`policy` command), admin only for changes. bytes = the command line.
    pub const RULE: u64 = 7;
    /// The audit trail, admin only: data[0] = how many lines, data[1] = how many of the
    /// newest to skip, bytes from data[2] = words a line must all hold (empty = every line).
    /// Reply data[0] = lines returned (as many as fit), bytes from data[1] = the lines,
    /// oldest first.
    pub const AUDIT: u64 = 8;
    /// Request bytes = `program`: the principal's memory budget and process limit on this
    /// node for procd. data[0] = badge. Reply data[0] = MiB (0 = unlimited), data[1] = max
    /// processes (0 = unlimited).
    pub const LIMITS: u64 = 9;
    /// Whether any login is required for the web interface: reply data[0] = 1 when some
    /// person has a token.
    pub const LOCKED: u64 = 10;
    /// Report a decision a service took on its own (pkgd, init, fabricd): data[0] = badge,
    /// data[1] = 1 allowed / 0 refused, bytes = `verb what`.
    pub const NOTE: u64 = 11;
    /// Passkeys (U4), from the signin service only (svc:gate). A challenge: data[0] = the
    /// session that will register a passkey, or 0 for a login. Reply label 0: data[0] = the
    /// person's principal id (0 for a login), bytes = 32 challenge bytes, then their name.
    /// A challenge is good once, for two minutes.
    pub const KEY_CHALLENGE: u64 = 12;
    /// Register: data[0] = the session; bytes from data[1] = `rpId\0origin\0label\0`, the
    /// clientDataJSON's length (u16 LE), clientDataJSON, then the attestationObject. Reply
    /// label 0: bytes = what was added.
    pub const KEY_REGISTER: u64 = 13;
    /// Log in: bytes = `rpId\0origin\0how\0`, the credential id's length (u8), the id, the
    /// clientDataJSON's length (u16 LE), clientDataJSON, authenticatorData's length (u16 LE),
    /// authenticatorData, then the DER signature. Reply as LOGIN.
    pub const KEY_LOGIN: u64 = 14;
    /// The cluster's name and certificate (setup proposal S2), bytes = a command line:
    /// `status`, `setup` (a console only: a one-time code for the setup page), `name <n>`,
    /// `local` (a local CA's certificate for the name); and from the setup page (webd), each
    /// with the console's code: `setup-check <code>`, `setup-name <code> <name>`,
    /// `setup-local <code>`, `setup-own <code>` (webd stored a checked certificate),
    /// `setup-acme <code>` (the setup service got one; gate renews it),
    /// `setup-finish <code>` (ends setup, answers an invite for admin). Reply bytes = text.
    pub const CLUSTER: u64 = 15;
    /// A key slot for an admin's passkey (setup proposal S4): data[0] = the session; bytes
    /// from data[1] = `rpId\0origin\0`, the credential id's length (u8), the id, the
    /// clientDataJSON's length (u16 LE) and clientDataJSON, authenticatorData's (u16 LE) and
    /// authenticatorData, the signature's (u16 LE) and the DER signature (an assertion to a
    /// KEY_CHALLENGE for that session), then the 32-byte salt and the passkey's 32-byte PRF
    /// output for it. Reply label 0: bytes = what was done.
    pub const KEY_SLOT: u64 = 16;
    /// A workload's own principal (gateway proposal G1), from procd: bytes = `name\0reads\0
    /// writes\0folders` (the tags its manifest asks to read and to write, and the store
    /// folders its mounts map, which it may see even when empty; comma separated). authd
    /// makes the principal (`kind = service`) the first time and keeps its tags current.
    /// Bytes = the name alone: only its principal (made if missing, never changed), as procd
    /// asks for the services an internal interface accepts.
    /// Reply label 0: data[0] = its badge (principal, session 0); 1 = error (another kind of
    /// principal has the name).
    pub const SERVICE: u64 = 17;
    /// Admin route management: bytes = list | add <route record> | remove <host> <path>.
    pub const ROUTE: u64 = 18;
    /// Login service: NUL-separated signin secret, client, exact redirect, S256 challenge.
    /// Returns a one-use code (60 seconds). Only svc:gate may issue grants.
    pub const GRANT: u64 = 19;
    /// Client: NUL-separated code, verifier, client, exact redirect. Returns badge + secret.
    pub const REDEEM: u64 = 20;
}

/// The host record (single-guest roadmap, Section 6.2): the settings that belong to one
/// machine and are read before its store opens, in the ESP file [`FILE`] ([`BYTES`],
/// plaintext, zero padded, written by init for the console). Text lines: [`MAGIC`], then
/// `<name> = <value>` for names in [`NAMES`]. Under a hypervisor the host's fw_cfg file
/// `opt/prism/<name>` comes first. Nothing secret belongs here, and every setting's absence
/// is its safe value.
pub mod host {
    pub const FILE: &str = "host";
    pub const MAGIC: &str = "PrismOS host 1";
    pub const BYTES: usize = 16 * 1024;
    /// The settings and what each is.
    pub const NAMES: [(&str, &str); 9] = [
        ("unlock", "tpm (the default): the machine unlocks its store itself through its TPM; person: someone unlocks it at every start; tpm-unmeasured: as tpm, and a machine that sealed to a measured kernel goes back to a slot that names none"),
        ("zfs-writable", "the ZFS pools and datasets this machine may write (none: all read-only)"),
        ("zfs-takeover", "from a hypervisor only, <guid>@<host>/<txg>: a ZFS pool to take, once, from a host that left it in use and is gone. On a machine: the web interface, Storage"),
        ("strict", "rules that are only logged until they are named here, comma separated: packages (a program of the boot image is replaced by the package of its own name only), sockets (a limit of sockets for each workload network; from a hypervisor only)"),
        ("linux-instance", "0: one node-wide linuxd (the fallback)"),
        ("linux-declared", "0: every Linux program gets both store and shares (the fallback)"),
        ("shares-legacy", "1: share:// mounts without a declared share (the fallback)"),
        ("gpud-store-reader", "0: gpud reads the machine's store directly (the fallback)"),
        ("detectd-store-scoped", "0: detectd gets the machine's store (the fallback)"),
    ];
    /// The values that turn a security default off (review 3, M5). The host record is a
    /// plain file on the boot partition, which services other than init can write: these
    /// are taken from the hypervisor (fw_cfg) only, and a host record that holds one is
    /// ignored for it. `zfs-writable` is not among them: it grants writes to pools the
    /// owner names, from a default of none, and is what the record is for on the metal.
    pub const WEAKENING: [(&str, &str); 5] = [
        ("linux-instance", "0"),
        ("linux-declared", "0"),
        ("shares-legacy", "1"),
        ("gpud-store-reader", "0"),
        ("detectd-store-scoped", "0"),
    ];

    /// Whether `name = value` turns a security default off ([`WEAKENING`]), or is the
    /// word to take a ZFS pool over: a file on the boot partition does not vouch that
    /// another host is gone (review 4, M4).
    pub fn weakens(name: &str, value: &str) -> bool {
        WEAKENING.iter().any(|(n, v)| *n == name && value.trim() == *v) || (name == "zfs-takeover" && !value.trim().is_empty())
    }
}

/// The unlock record (setup proposal S4): what a node reads before it has the cluster
/// secret, in the ESP file [`FILE`] (64 KiB, plaintext, written by authd, zero padded).
/// Text lines: [`MAGIC`], then `site <cluster name>`, `mac <hex>` and `address <ipv4>` of
/// the web interface's network, `cert <base64 PEM chain>` and `key <base64 PEM key>` (only
/// while there are slots), and `slot <person> <credential id> <salt> <sealed>` (base64url)
/// per passkey that unlocks.
///
/// A slot's key is `BLAKE3-derive_key(KEY_CONTEXT, PRF output for its salt)`; `sealed` is
/// the cluster secret under ChaCha20-Poly1305 with that key and a zero nonce (each key
/// seals one message: a new salt makes a new key).
pub mod unlock {
    pub const FILE: &str = "unlock";
    pub const MAGIC: &str = "PrismOS unlock 1";
    pub const KEY_CONTEXT: &str = "PrismOS unlock v1";
    /// Slots kept at most.
    pub const MAX_SLOTS: usize = 16;
}

/// What a file is to a browser, by its name: the Content-Type webd serves it with and how
/// the web interface shows it. One table for both, so a file the interface offers to preview
/// is always served with a type the browser renders.
pub mod media {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Kind {
        /// Raster images, shown in an `<img>`.
        Image,
        /// SVG: shown in an `<img>` only (scripts in an image never run), served under a
        /// sandboxing Content-Security-Policy.
        Svg,
        /// Shown in a `<video controls>`; formats a browser cannot play fall back to a
        /// download link.
        Video,
        Audio,
        /// Everything else: served as `application/octet-stream`, never rendered inline.
        Other,
    }

    /// Extensions (lower case) to (Content-Type, kind). Text and HTML are deliberately
    /// absent: a stored file is never served as a document of the admin origin.
    const TABLE: &[(&str, &str, Kind)] = &[
        ("png", "image/png", Kind::Image),
        ("jpg", "image/jpeg", Kind::Image),
        ("jpeg", "image/jpeg", Kind::Image),
        ("gif", "image/gif", Kind::Image),
        ("webp", "image/webp", Kind::Image),
        ("bmp", "image/bmp", Kind::Image),
        ("avif", "image/avif", Kind::Image),
        ("ico", "image/x-icon", Kind::Image),
        ("svg", "image/svg+xml", Kind::Svg),
        ("mp4", "video/mp4", Kind::Video),
        ("m4v", "video/mp4", Kind::Video),
        ("mov", "video/quicktime", Kind::Video),
        ("webm", "video/webm", Kind::Video),
        ("mkv", "video/x-matroska", Kind::Video),
        ("ogv", "video/ogg", Kind::Video),
        ("mp3", "audio/mpeg", Kind::Audio),
        ("m4a", "audio/mp4", Kind::Audio),
        ("wav", "audio/wav", Kind::Audio),
        ("ogg", "audio/ogg", Kind::Audio),
        ("opus", "audio/ogg", Kind::Audio),
        ("flac", "audio/flac", Kind::Audio),
    ];

    fn lookup(name: &str) -> Option<&'static (&'static str, &'static str, Kind)> {
        let base = name.rsplit('/').next().unwrap_or(name);
        let (stem, ext) = base.rsplit_once('.')?;
        if stem.is_empty() || ext.len() > 5 {
            return None;
        }
        TABLE.iter().find(|(e, _, _)| e.eq_ignore_ascii_case(ext))
    }

    /// How the web interface shows a file of this name.
    pub fn kind(name: &str) -> Kind {
        lookup(name).map(|e| e.2).unwrap_or(Kind::Other)
    }

    /// The Content-Type a file of this name is served with.
    pub fn content_type(name: &str) -> &'static str {
        lookup(name).map(|e| e.1).unwrap_or("application/octet-stream")
    }
}

#[cfg(test)]
mod tests {
    use super::media::{self, Kind};

    #[test]
    fn a_takeover_word_in_the_host_record_is_never_taken() {
        // (Review 4, M4: a file on the boot partition does not vouch that a host is gone.)
        assert!(crate::host::weakens("zfs-takeover", "2153550290297335901"));
        assert!(crate::host::weakens("zfs-takeover", " 0x1de3 "));
        assert!(crate::host::weakens("zfs-takeover", "1@host/5"));
        assert!(!crate::host::weakens("zfs-takeover", " "));
        assert!(!crate::host::weakens("zfs-writable", "2153550290297335901"));
    }

    #[test]
    fn blk_ranges_do_not_wrap() {
        use super::blk::{frame_fits, lba_fits};
        // In range.
        assert!(lba_fits(0, 8, 8) && lba_fits(100, 2048, 2148));
        assert!(frame_fits(0, 8, 4096) && frame_fits(512, 7, 4096));
        // Past the end.
        assert!(!lba_fits(1, 8, 8) && !frame_fits(512, 8, 4096));
        // Wrapping sums (what the old `lba + sectors > len` and `off + bytes > frame`
        // let through): refused.
        assert!(!lba_fits(u64::MAX - 2046, 2048, 10));
        assert!(!lba_fits(u64::MAX, 1, u64::MAX));
        assert!(!frame_fits(usize::MAX - 4095, 8, 4096));
        assert!(!frame_fits(usize::MAX, 1, usize::MAX));
        // Zero and oversized transfers.
        assert!(!lba_fits(0, 0, 8) && !lba_fits(0, 2049, 1 << 20));
    }
    use super::store::*;

    #[test]
    fn system_tags() {
        for t in ["program:gate", "ui:app.wasm", "rootfs:nginx-rootfs.tar", "package:ui", "manifest:gpu", "installed", "ramdisk", "principal", "version:3", "backup-of:12", "linux", "linux:frigate"] {
            assert!(system_tag(t), "{t}");
        }
        for t in ["public", "shared", "share:bob", "file", "model", "gguf", "camera", "linuxish", "programs", "role", "sys"] {
            assert!(!system_tag(t), "{t}");
        }
    }

    #[test]
    fn hidden_files() {
        assert!(hidden_file(&["program:gate", "installed"], "system", true));
        assert!(hidden_file(&["ui:app.wasm"], "admin", true));
        assert!(hidden_file(&["file"], "system", true), "owned by the machine");
        assert!(hidden_file(&["linux", "linux:frigate"], "frigate", false), "a Linux blob with no path");
        assert!(!hidden_file(&["linux", "camera"], "frigate", true), "a Linux program's file at a path");
        assert!(!hidden_file(&["file", "public"], "admin", true));
        assert!(!hidden_file::<&str>(&[], "bob", true));
    }

    #[test]
    fn system_folders() {
        for p in ["/bin", "/lib", "/lib/ui", "/lib/linux/", "/etc/manifests", "/var/recorderd", "/backups/node1/home"] {
            assert!(system_folder(p), "{p}");
        }
        for p in ["/", "/home", "/home/admin", "/home/admin/lib", "/library", "/binaries", "/varnish"] {
            assert!(!system_folder(p), "{p}");
        }
    }

    #[test]
    fn media_types() {
        assert_eq!(media::content_type("/home/a/cat.PNG"), "image/png");
        assert_eq!(media::content_type("x.jpeg"), "image/jpeg");
        assert_eq!(media::content_type("x.jpg"), "image/jpeg");
        assert_eq!(media::content_type("x.webp"), "image/webp");
        assert_eq!(media::content_type("x.svg"), "image/svg+xml");
        assert_eq!(media::content_type("clip.mp4"), "video/mp4");
        assert_eq!(media::content_type("clip.m4v"), "video/mp4");
        assert_eq!(media::content_type("clip.mov"), "video/quicktime");
        assert_eq!(media::content_type("clip.webm"), "video/webm");
        assert_eq!(media::content_type("clip.mkv"), "video/x-matroska");
        for other in ["index.html", "a.js", "notes.txt", "noext", ".png", "dir.png/file", "x.exe"] {
            assert_eq!(media::content_type(other), "application/octet-stream", "{other}");
            assert_eq!(media::kind(other), Kind::Other, "{other}");
        }
        assert_eq!(media::kind("a.gif"), Kind::Image);
        assert_eq!(media::kind("a.bmp"), Kind::Image);
        assert_eq!(media::kind("a.Svg"), Kind::Svg);
        assert_eq!(media::kind("a.MOV"), Kind::Video);
        assert_eq!(media::kind("a.mp3"), Kind::Audio);
    }
}
