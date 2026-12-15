//! Cooperative multitasking + blocking IPC rendezvous + capability transfer.
//!
//! Each task has its own kernel stack and its own address space (CR3). Tasks run
//! in ring 3; they enter the kernel via `int 0x80`. Scheduling is cooperative:
//! a task yields by blocking on IPC (or exiting), at which point `schedule()`
//! saves its kernel context (`switch_context`) and resumes another task.
//!
//! When a task blocks inside a syscall, its trap frame stays on its own kernel
//! stack; resuming it returns from `schedule()`, back through `isr_dispatch`, and
//! the interrupt stub `iretq`s to user space as if nothing happened.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::cap::{Cap, CapTable, ObjKind, Rights};
use crate::gdt;
use crate::paging;
use crate::serial;
use crate::user;

pub const MAX_TASKS: usize = 64;
const KSTACK: usize = 32768;

pub const ST_UNUSED: u8 = 0;
pub const ST_RUNNABLE: u8 = 1;
pub const ST_BLOCKED: u8 = 2;
pub const ST_DEAD: u8 = 3;
/// A task that took a fatal fault and is being delegated to a supervisor. It is
/// parked (not runnable) until the supervisor kills it or resumes it.
pub const ST_FAULTED: u8 = 4;
/// Spawned but NOT yet released: fully constructed, capabilities may still be
/// granted, but it is not on any run queue and cannot execute until `start_task`.
/// This is how a resource manager spawns children STOPPED, wires them (incl. named
/// session routing), then starts them — no boot race.
pub const ST_SUSPENDED: u8 = 5;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FpuArea(pub [u8; 512]);

#[repr(C, align(16))]
pub struct Task {
    pub state: u8,
    pub cr3: u64,
    /// PCID (0..4094) tagging this task's address space, so its user TLB entries
    /// survive a context switch (CR3.NOFLUSH). 0 is reserved for the kernel boot
    /// space; user spaces get 1..MAX_PCID. Unused when the CPU lacks PCID.
    pub pcid: u16,
    pub kstack_top: u64,
    /// Physical base of this task's kernel stack, allocated from PMM (untyped-
    /// managed memory) at spawn and freed at teardown. 0 for the boot/idle task
    /// (which uses the bootstrap stack). Task creation thus consumes untyped
    /// memory rather than a pre-committed static array.
    pub kstack_phys: u64,
    pub kctx: u64, // saved kernel RSP while switched out
    pub entry: u64,
    pub user_rsp: u64,
    pub start_arg: u64,
    /// seL4 `seL4_TCBFlag_fpuDisabled`: when true this task is not allowed to use
    /// the FPU, so the switch skips FXSAVE/FXRSTOR for it (like seL4). Set by a
    /// task on itself at start (the fair-IPC benchmark does this, matching
    /// sel4bench, whose default Call/ReplyRecv threads have FPU disabled).
    pub fpu_disabled: bool,
    pub caps: CapTable,
    // blocking state
    pub blk_ep: u64,
    pub blk_kind: u8, // 0 none, 1 send, 2 recv
    pub result: u64,
    /// Message this task wants to send (while blocked in SYS_SEND) or the message
    /// delivered to it (after a matching send/receive). Lives in the TCB so many
    /// concurrent senders each keep their own payload (no overwrite).
    pub msg: Msg,
    pub msg_nwords: usize, // how many words the caller asked to receive
    // pending delivered capabilities (sender -> receiver)
    pub has_cap: bool,
    pub pend_cap: Cap,
    pub pend_caps: CapXfer,
    pub last_obj: u64, // id of the most recently created object (for destroy(0))
    pub last_recv_slot: i16, // slot of the most recently received transferred cap
    pub last_badge: u64, // badge of the most recently received message's sender
    /// One-shot reply binding: set when the last received message came from a
    /// Call. SYS_REPLY sends the reply here and then clears it (single-use), so a
    /// server can only reply to its actual caller — never an arbitrary endpoint.
    pub pending_reply_to: i16,
    pub pending_reply_ep: u64,
    pub parent: i16,   // parent tid (-1 for root/kernel-spawned)
    /// True when this thread SHARES another TCB's VSpace (CR3). A thread created
    /// via SYS_THREAD_CREATE does not own its page tables, so teardown must NOT
    /// free_cr3 (the owner's exit does). Mirrors seL4's TCB VSpace sharing.
    pub shared_vspace: bool,
    /// Fault delegation (seL4-style): if `sup_tid >= 0`, a fault in this task is
    /// reported to that supervisor (its notification cap at `sup_notif`) instead
    /// of the task being killed unconditionally. -1 = no supervisor.
    pub sup_tid: i16,
    pub sup_notif: i16, // slot in the supervisor's cap table of the fault Notification
    pub fault_addr: u64, // CR2 of the last fault (valid while BLK_FAULTED)
    pub fault_rip: u64,  // instruction pointer at the fault
    pub fault_err: u64,  // error code / vector
    pub exit_code: i64,
    pub waking_at: u64, // tick to wake from sleep (0 = not sleeping)
    /// park()/unpark(): a pending unpark that arrived before/independently of a
    /// park is latched here so the next park returns immediately (no lost wakeup).
    pub unpark_pending: bool,
    pub pref_cpu: u8,  // core this task is pinned to (SMP)
    pub prio: u8,      // scheduling priority (0 = highest); same-prio is round-robin
    // ---- MCS-style scheduling context (bind 1:1 to the TCB) ----
    /// Budget in timer ticks this task may run per `sc_period` (0 = unbounded,
    /// i.e. a classic scheduling-context-free task; default).
    pub sc_budget: u64,
    /// Period in timer ticks over which the budget is replenished (0 = unbounded).
    pub sc_period: u64,
    /// Remaining budget in the current period.
    pub sc_remaining: u64,
    /// Tick at which the current period ends (replenishment point).
    pub sc_period_end: u64,
    /// Total timer ticks this task has actually run (charged in sc_tick) — an
    /// observable measure of CPU share for the MCS budget test.
    pub ticks_run: u64,
    /// The retyped TCB object id this task runs under (0 = kernel-spawned, no TCB).
    pub tcb_obj: u64,
    /// Status of the reply a blocked Caller received. 0 = normal reply from the
    /// server; CALL_STATUS_PEER_DIED / CALL_STATUS_TIMEOUT are set by the kernel
    /// when a server dies mid-call or the Call deadline expires, so a client can
    /// tell "the peer failed" apart from a legitimate reply (liveness).
    pub call_status: u32,
    /// Absolute tick at which a BLK_CALL caller gives up waiting (0 = no deadline).
    /// Set from a Call's timeout hint; checked in `wake_sleepers` (the timer path).
    pub call_deadline: u64,
    pub fpu: FpuArea, // FXSAVE area (x87/SSE state), 16-byte aligned
}

/// The Call returned normally (the server replied).
pub const CALL_STATUS_OK: u32 = 0;
/// The Call's server died (or its endpoint was destroyed) before replying.
pub const CALL_STATUS_PEER_DIED: u32 = 1;
/// The Call's deadline elapsed before the server replied.
pub const CALL_STATUS_TIMEOUT: u32 = 2;
impl Task {
    const fn new() -> Self {
        Task {
            state: ST_UNUSED,
            cr3: 0,
            pcid: 0,
            kstack_top: 0,
            kstack_phys: 0,
            kctx: 0,
            entry: 0,
            user_rsp: 0,
            start_arg: 0,
            shared_vspace: false,
            fpu_disabled: false,
            caps: CapTable::new(),
            blk_ep: 0,
            blk_kind: 0,
            result: 0,
            msg: Msg::empty(),
            msg_nwords: 0,
            has_cap: false,
            pend_cap: crate::cap::EMPTY_CAP,
            pend_caps: EMPTY_XFER,
            last_obj: 0,
            last_recv_slot: -1,
            last_badge: 0,
            pending_reply_to: -1,
            pending_reply_ep: 0,
            parent: -1,
            sup_tid: -1,
            sup_notif: -1,
            fault_addr: 0,
            fault_rip: 0,
            fault_err: 0,
            exit_code: 0,
            waking_at: 0,
            unpark_pending: false,
            pref_cpu: 0,
            prio: 128,
            sc_budget: 0,
            sc_period: 0,
            sc_remaining: 0,
            sc_period_end: 0,
            ticks_run: 0,
            tcb_obj: 0,
            call_status: CALL_STATUS_OK,
            call_deadline: 0,
            fpu: FpuArea([0; 512]),
        }
    }
}

/// Task control blocks are heap-allocated (from the kernel heap, which draws
/// frames from PMM/untyped) rather than embedded in a fixed array. `TASKS` is a
/// table of pointers; a slot is allocated on first use and freed on teardown.
/// The table length is still bounded (MAX_TASKS) — like seL4's TCB pool bound —
/// but each TCB's memory is untyped-backed, matching the seL4 model where the
/// root task retypes untyped into TCB objects.
pub static mut TASKS: [*mut Task; MAX_TASKS] = [core::ptr::null_mut(); MAX_TASKS];

/// Physical base of each slot's TCB backing memory (carved from PMM/untyped).
static mut TCB_PHYS: [u64; MAX_TASKS] = [0; MAX_TASKS];
const TCB_FRAMES: usize =
    (core::mem::size_of::<Task>() + crate::pmm::FRAME_SIZE - 1) / crate::pmm::FRAME_SIZE;
pub static mut CURRENT: usize = 0;

// ---- PCID allocator (address-space tags for TLB retention across switches) ----
// PCID 0 is reserved for the kernel boot space. Each user address space receives
// a PCID that is NEVER reused (monotonic 1..=MAX_PCID). This is deliberate: if a
// PCID were recycled while another core still held stale TLB entries under it,
// INVPCID on the local core would not clear the remote one (no IPI broadcast) and
// the new space could resolve the old one's mappings. Never reusing a tag makes
// stale entries permanently unreachable (lookups are PCID-qualified) at the cost
// of a finite tag space — ample here (MAX_TASKS=64 concurrent, 4094 tags). When
// exhausted we fall back to PCID 0 (full flush), which is still correct.
pub const MAX_PCID: u16 = 4094;
static mut PCID_NEXT: u16 = 1;

/// Allocate a fresh PCID for a new address space. Monotonic (never reused). An
/// exhausted pool returns 0 = "no PCID", meaning that space takes the full-flush
/// path (correct, just slower). Caller holds SCHED or is single-core at spawn.
fn pcid_alloc() -> u16 {
    unsafe {
        if !crate::cpu::PCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) { return 0; }
        let p = PCID_NEXT;
        if p >= MAX_PCID {
            return 0; // exhausted: full-flush fallback (never happens at our scale)
        }
        PCID_NEXT = p + 1;
        p
    }
}


/// Return `*mut Task` for slot `i`, allocating (from the heap/untyped) on first
/// use. Returns null on allocation failure.
fn ensure_task(i: usize) -> *mut Task {
    unsafe {
        if TASKS[i].is_null() {
            let phys = match crate::pmm::alloc_contiguous(TCB_FRAMES) {
                Some(p) => p,
                None => return core::ptr::null_mut(),
            };
            let t = phys as *mut Task;
            core::ptr::write(t, Task::new());
            TCB_PHYS[i] = phys;
            TASKS[i] = t;
        }
        TASKS[i]
    }
}

// Per-CPU scheduling state (SMP, stage 1). Each core has its own current-task
// id and idle (boot) context; task placement is pinned by `Task::pref_cpu`.
const MAX_CORES: usize = 8;
/// Cache-line-padded cell: prevents false sharing when each core writes its own
/// slice of a per-core array. Two adjacent cores' `CUR_BY_CORE[i]` live in the
/// same 64-byte line without this, so every context switch on core A invalidates
/// core B's copy — the core source of multi-core slowdown we measured.
#[repr(C, align(64))]
pub struct Pad64<T>(pub T);
static mut CUR_BY_CORE: [Pad64<usize>; MAX_CORES] = [const { Pad64(0) }; MAX_CORES];
static mut IDLE_KCTX: [u64; MAX_CORES] = [0; MAX_CORES];
static mut IDLE_FPU: [FpuArea; MAX_CORES] = [const { FpuArea([0; 512]) }; MAX_CORES];
static mut BOOT_CR3_BY_CORE: [u64; MAX_CORES] = [0; MAX_CORES];
static mut IDLE_CR3: [u64; MAX_CORES] = [0; MAX_CORES];
static AP_READY: [Pad64<core::sync::atomic::AtomicBool>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
];

static SCHED_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Persistent-system mode: when set, an idle scheduler with only blocked services
/// (recv/notify/sleep) does NOT conclude "deadlock" or end the round — it idles
/// waiting for interrupts (device IRQs, timer) and keeps the system alive. This is
/// what a running desktop (persistent servers + event-driven input) needs.
static PERSISTENT: AtomicBool = AtomicBool::new(false);
pub fn set_persistent() { PERSISTENT.store(true, Ordering::Relaxed); }
pub fn is_persistent() -> bool { PERSISTENT.load(Ordering::Relaxed) }

pub static PREEMPTIONS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Snapshot stats recorded at task death, before its table is reclaimed.
pub static CAPS_TRANSFERRED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static IPC_MSGS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// IPC fastpath hits: rendezvous satisfied immediately (peer already waiting), so
/// the kernel switched straight to the peer instead of blocking + rescheduling.
pub static IPC_FASTPATH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Per-CPU plain IPC counters. The hot IPC path bumps ONLY the local core's slot
/// (no `lock xadd` / cross-core contention), removing ~20-40 cycles per IPC that
/// the global atomic's fetch_add cost. Summed on read for reporting/tests.
/// Cache-line padded (Pad64): without it, all cores' counters share ONE 64-byte
/// line, and since every core bumps its slice on every IPC the line ping-pongs
/// between cores — false sharing directly on the IPC fastpath.
static mut IPC_MSGS_PC: [Pad64<u64>; MAX_CORES] = [const { Pad64(0) }; MAX_CORES];
static mut IPC_FAST_PC: [Pad64<u64>; MAX_CORES] = [const { Pad64(0) }; MAX_CORES];
#[inline]
fn bump_ipc_msg() {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    unsafe { IPC_MSGS_PC[c].0 = IPC_MSGS_PC[c].0.wrapping_add(1); }
}
#[inline]
fn bump_ipc_fast() {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    unsafe { IPC_FAST_PC[c].0 = IPC_FAST_PC[c].0.wrapping_add(1); }
}
pub fn ipc_msg_count() -> u64 {
    let mut n = IPC_MSGS.load(Ordering::Relaxed);
    for i in 0..MAX_CORES { unsafe { n = n.wrapping_add(IPC_MSGS_PC[i].0); } }
    n
}
pub fn ipc_fastpath_count() -> u64 {
    let mut n = IPC_FASTPATH.load(Ordering::Relaxed);
    for i in 0..MAX_CORES { unsafe { n = n.wrapping_add(IPC_FAST_PC[i].0); } }
    n
}
pub static USER_OBJ_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static TOPO_APPLIES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static TOPO_ROLLBACKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static LAST_TOPO_MINTED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static LAST_TOPO_REVOKED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static SHM_READER_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static WAYLAND_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static GPU_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static INPUT_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// A userland VMM performed a real VM-entry from ring 3 (VM-exit HLT observed).
pub static VMM_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The userland VMM at least performed a VM-entry attempt (didn't fail to launch).
pub static VMM_ENTERED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static VMM_MECH_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);pub static INPUT_SETUP_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static INPUT_IRQ_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Region object id of the Wayland compositor framebuffer, so the GPU driver can
/// scan out the SAME pixels the compositor composed (end-to-end display link).
pub static WAYLAND_FB_OBJ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static WAYLAND_FB_NOTIF: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static WAYLAND_FB_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static FS_CLIENT_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static SHELL_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static BLK_CLIENT_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static FSDISK_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static MOUNT_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static DYMOUNT_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static HANDLE_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static BLKWRITE_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static FSWRITE_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static SHELL2_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static NET_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static NETDRV_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static P1_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static P2_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static P4_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static P3_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static AP_USER_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static IPCQ_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static TIMER_SERVER_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static RUST_USER_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static CALC_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static VEC_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static CAP_XFER_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static CAPD_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static SHM_XFER_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Fault-delegation demo: set when the supervisor logs SUP_FIXED_OK (the faulted
/// child was resumed and re-executed the faulting instruction successfully) and
/// SUP_KILLED_BAD (the second fault was delegated and the supervisor killed it).
pub static FAULT_RESUME_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static FAULT_KILL_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static FAULT_DELEGATED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Set when a client sent to a dynamically-created Endpoint object and got the
/// reply (the object-id -> EPS-slot resolution path works end to end).
pub static EPOBJ_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Counts clients that verified the badge-demultiplexed reply (expect 2).
pub static BADGE_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Priority-ordering test: records the order the priolog tasks logged their ids.
pub static PRIO_ORDER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub static PRIO_SEQ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Notification bitmap test: set when the waiter observed both signal bits.
pub static NOTIF_BITS_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static AP_LAST_TID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static TOPO_V1_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static TOPO_IDEM_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static TOPO_V2_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static BLKDRV_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static TASKS_EXITED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static LAST_RECV_TRANSFER_OK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub fn is_active() -> bool { SCHED_ACTIVE.load(Ordering::Relaxed) }
pub fn activate() { SCHED_ACTIVE.store(true, Ordering::Relaxed); }

global_asm!(
    r#"
    .section .text
    // fn switch_context(old_rsp, new_rsp, old_fpu, new_fpu, *meta)
    //   rdi=old_rsp  rsi=new_rsp  rdx=old_fpu  rcx=new_fpu  r8=*SwitchMeta
    // SwitchMeta (5 u64): [0]=cr3 value (0=skip)  [1]=tss_rsp0 addr  [2]=gs_rsp addr
    //                     [3]=kstack top  [4]=reserved
    // Does the WHOLE switch inline: stores incoming kernel stack top into TSS.rsp0
    // and gs:[8] (syscall rsp), writes CR3, FXSAVE/FXRSTOR, and swaps callee-saved
    // GPRs + rsp — no C function calls on the hot path.
    .global switch_context
switch_context:
    /* Save this task's RFLAGS, then disable interrupts for the switch: we are
     * about to overwrite TSS.rsp0 with the incoming task's kernel stack and swap
     * stacks. A timer in that window would use the new TSS.rsp0 on the old stack
     * -> mismatched frames -> intermittent kernel #GP. The incoming task restores
     * its OWN saved RFLAGS (incl. IF) via popfq, so IF is per-task-correct. */
    cli
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    // r8 still valid (not clobbered by pushes).
    mov r9, [r8 + 24]           /* kstack top */
    mov rax, [r8 + 16]          /* gs_rsp addr */
    mov [rax], r9               /* gs:[8] = kstack top (syscall entry stack) */
    mov rax, [r8 + 8]           /* tss_rsp0 addr */
    mov [rax], r9               /* TSS.rsp0 = kstack top (int-trap stack) */
    /* Skip FXSAVE if prev task has FPU disabled (meta bit0). */
    test qword ptr [r8 + 32], 1
    jnz 5f
    fxsave [rdx]
5:
    mov [rdi], rsp
    mov rax, [r8]               /* cr3 value */
    test rax, rax
    jz 1f
    mov cr3, rax
1:
    mov rsp, rsi
    /* Skip FXRSTOR if next task has FPU disabled (meta bit1). */
    test qword ptr [r8 + 32], 2
    jnz 6f
    fxrstor [rcx]
6:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
"#
);

/// Metadata for the fused asm switch (layout MUST match switch_context above).
#[repr(C)]
pub struct SwitchMeta {
    pub cr3: u64,
    pub tss_rsp0_addr: u64,
    pub gs_rsp_addr: u64,
    pub kstack_top: u64,
    /// bit0 = skip FXSAVE (prev FPU-disabled), bit1 = skip FXRSTOR (next FPU-disabled).
    pub fpu_flags: u64,
}

extern "C" {
    fn switch_context(old_rsp: *mut u64, new_rsp: u64, old_fpu: *mut u8, new_fpu: *const u8,
                      meta: *const SwitchMeta);
}

// ---- Task bootstrap: first code a freshly scheduled task runs (in ring 0). ----
#[no_mangle]
pub extern "C" fn task_bootstrap() -> ! {
    // Reached after switch_context dispatches this task on whatever core runs it.
    // If that core is not the BSP, a user task is being dispatched on an AP.
    if crate::smp::this_cpu() != 0 {
        AP_USER_OK.store(true, Ordering::SeqCst);
    }
    let me = cur();
    let (cr3, entry, user_rsp, start_arg) = { let t = task(me); (t.cr3, t.entry, t.user_rsp, t.start_arg) };
    // Record that a user task is entering ring-3, and on which core.
    if crate::smp::this_cpu() != 0 {
        AP_USER_OK.store(true, Ordering::SeqCst);
    }
    unsafe { user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
}

fn cur() -> usize {
    let me = crate::smp::this_cpu();
    unsafe { CUR_BY_CORE[me & (MAX_CORES - 1)].0 }
}

/// This core's current task id (public accessor for syscall dispatch).
pub fn cur_tid() -> usize {
    // Per-CPU current is maintained by schedule() in CUR_BY_CORE on every core,
    // including APs, so it is the single source of truth everywhere.
    cur()
}

/// Pin a task to a specific core (used to place user work on APs).
/// Pin `tid` to `cpu`. If it is RUNNABLE, move it to that core's ready queue.
/// `cpu == 0xFF` means "pooled": leave it off any core queue; the BSP's
/// balancing (`rebalance`) will place it on an idle AP.
pub fn set_pref_cpu(tid: usize, cpu: u8) {
    // Move the task between per-core run-queues using each queue's OWN lock (a
    // running/pinned task lives on exactly one core's queue; each queue is guarded
    // by its core's lock now, not the global SCHED). Removals/pushes are sequential
    // (never nested) so no two-lock ordering is needed.
    let old = task(tid).pref_cpu;
    if old != 0xFF {
        let oc = old as usize;
        let _l = crate::sync::sched_lock_core(oc);
        rq_remove_from_locked(oc, tid);
    }
    task_mut(tid).pref_cpu = cpu;
    if cpu != 0xFF && task(tid).state == ST_RUNNABLE {
        let nc = cpu as usize;
        let _l = crate::sync::sched_lock_core(nc);
        rq_push_locked(nc, tid);
    }
}

/// Remove `tid` from ONE core's ready queue. Caller holds that core's lock.
fn rq_remove_from_locked(core: usize, tid: usize) {
    let c = core & (MAX_CORES - 1);
    unsafe {
        let mut w = 0usize;
        let len = RQ_LEN[c].0;
        for r in 0..len {
            if RQ[c][r] != tid { RQ[c][w] = RQ[c][r]; w += 1; }
        }
        RQ_LEN[c].0 = w;
        RQ_ATOMIC[c].0.store(w, Ordering::Release);
    }
}

/// Retire a demo task that no AP ever claimed. If an AP has claimed it (its
/// pref_cpu was changed from the pool marker 0xFF to a real core) we must NOT
/// kill it: that AP is about to run it and will mark it DEAD on exit via
/// exit_with/cur_tid. Killing a claimed task races the AP and makes the AP's
/// pick_next find nothing (a spurious demo failure).
pub fn retire_task(tid: usize) {
    let _l = crate::sync::SCHED.lock();
    rq_remove_locked(tid);
    let t = task_mut(tid);
    let unclaimed = t.pref_cpu == 0xFF;
    if unclaimed && (t.state == ST_RUNNABLE || t.state == ST_BLOCKED) {
        t.state = ST_DEAD;
    }
}

/// Balance a pooled task (pref_cpu == 0xFF) onto a free AP core's ready queue.
/// Called by the BSP after spawning a pool task: it walks the pool and hands
/// each to a core that isn't the BSP, so APs pick it up from their own queue
/// (no 0xFF sentinel is scanned by the APs anymore). Returns how many placed.
pub fn rebalance(ap_cores: &[usize]) -> usize {
    if ap_cores.is_empty() { return 0; }
    let _l = crate::sync::SCHED.lock();
    let mut placed = 0usize;
    let mut rr = 0usize;
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        if t.state == ST_RUNNABLE && t.pref_cpu == 0xFF {
            let core = ap_cores[rr % ap_cores.len()];
            rr += 1;
            t.pref_cpu = core as u8;
            rq_push_locked(core, i);
            placed += 1;
        }
    }
    placed
}

fn task_mut(i: usize) -> &'static mut Task {
    unsafe { &mut *ensure_task(i) }
}
fn task(i: usize) -> &'static Task {
    unsafe { &*ensure_task(i) }
}

/// Public accessors for the syscall layer (idt.rs), which manipulates TCB fields
/// (cap tables, last_obj, etc.) by task id.
pub fn task_ref(i: usize) -> &'static Task {
    task(i)
}
pub fn task_mut_ref(i: usize) -> &'static mut Task {
    task_mut(i)
}

/// Kernel stack size per task (bytes), and the number of frames it spans.
const KSTACK_FRAMES: usize = (KSTACK + crate::pmm::FRAME_SIZE - 1) / crate::pmm::FRAME_SIZE;

/// Allocate a task's kernel stack from PMM (untyped-managed physical memory).
/// Returns (phys_base, top_va). The kernel identity map makes VA == PA, so we set
/// up the initial switch_context frame on the stack directly.
fn alloc_kstack() -> Option<(u64, u64)> {
    let base = crate::pmm::alloc_contiguous(KSTACK_FRAMES)?;
    // Zero it so stale data can never leak into a new task's kernel frames.
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, KSTACK_FRAMES * crate::pmm::FRAME_SIZE) };
    let top = (base + KSTACK as u64) & !0xF;
    Some((base, top))
}

/// Free a task's kernel stack back to the PMM.
fn free_kstack(phys: u64) {
    if phys == 0 {
        return;
    }
    for p in 0..KSTACK_FRAMES {
        crate::pmm::free_frame(phys + (p * crate::pmm::FRAME_SIZE) as u64);
    }
}

/// Initialise a task's kernel context on its freshly-allocated stack: 6 zeroed
/// callee-saved registers then the task_bootstrap return address, with kctx
/// pointing at them so switch_context restores into task_bootstrap.
fn init_task_kstack(t: &mut Task, phys: u64, top: u64) {
    t.kstack_phys = phys;
    t.kstack_top = top;
    let ret_slot = (top - 8) as *mut u64;
    unsafe {
        *ret_slot = task_bootstrap as usize as u64;
        for k in 0..6 {
            *((top - 16 - k * 8) as *mut u64) = 0;
        }
    }
    t.kctx = top - 56;
}

// ---- Per-CPU ready queue (SMP stage 2) ----
// A real run-queue per core instead of "scan the whole TASKS table for a magic
// pool marker". `enqueue` is called by spawn / set_affinity / wake; a core pops
// its own head. Guarded by `sync::SCHED`. Tasks pinned to a core go to that
// core's queue; pooled tasks (any AP) are round-robined by the BSP when it
// balances, so there is no 0xFF sentinel anymore.
const RQ_MAX: usize = MAX_TASKS;
static mut RQ: [[usize; RQ_MAX]; MAX_CORES] = [[usize::MAX; RQ_MAX]; MAX_CORES];
static mut RQ_LEN: [Pad64<usize>; MAX_CORES] = [const { Pad64(0) }; MAX_CORES];
/// Per-core run-queue length as an atomic, so an idle AP can poll "is there work
/// for me?" WITHOUT taking the global SCHED lock every iteration (that poll was a
/// major source of cross-core lock traffic / cache-line bouncing under load).
/// Updated under SCHED alongside RQ_LEN. Cache-line padded (Pad64) so an idle
/// core polling its own count doesn't bounce the line against cores enqueueing.
static RQ_ATOMIC: [Pad64<core::sync::atomic::AtomicUsize>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
];

/// Push `tid` onto `core`'s ready queue if it is RUNNABLE and not already queued.
/// Caller holds `sync::SCHED`.
fn rq_push_locked(core: usize, tid: usize) {
    let c = core & (MAX_CORES - 1);
    unsafe {
        let len = RQ_LEN[c].0;
        if len >= RQ_MAX { return; }
        for k in 0..len { if RQ[c][k] == tid { return; } }
        RQ[c][len] = tid;
        RQ_LEN[c].0 = len + 1;
        RQ_ATOMIC[c].0.store(len + 1, Ordering::Release);
    }
}

/// Remove `tid` from every core's ready queue. Caller holds `sync::SCHED`.
fn rq_remove_locked(tid: usize) {
    unsafe {
        for c in 0..MAX_CORES {
            let mut w = 0usize;
            let len = RQ_LEN[c].0;
            for r in 0..len {
                if RQ[c][r] != tid { RQ[c][w] = RQ[c][r]; w += 1; }
            }
            RQ_LEN[c].0 = w;
            RQ_ATOMIC[c].0.store(w, Ordering::Release);
        }
    }
}

/// True if `core`'s queue has at least one runnable entry. Caller holds SCHED.
fn rq_has_runnable_locked(core: usize) -> bool {
    let c = core & (MAX_CORES - 1);
    unsafe {
        let len = RQ_LEN[c].0;
        for k in 0..len {
            let tid = RQ[c][k];
            if tid < MAX_TASKS && task(tid).state == ST_RUNNABLE { return true; }
        }
    }
    false
}

/// Pop the first runnable task from `core`'s queue (dropping stale entries).
/// Caller holds `sync::SCHED`.
fn rq_pop_locked(core: usize) -> usize {
    let c = core & (MAX_CORES - 1);
    unsafe {
        loop {
            let len = RQ_LEN[c].0;
            if len == 0 { return 0; }
            // Highest priority first (lower prio number = higher priority). Among
            // equal priority, take the oldest (lowest index = FIFO order).
            let mut best: usize = 0;
            let mut best_prio: u16 = u16::MAX;
            let mut found = false;
            for k in 0..len {
                let t = RQ[c][k];
                // Skip a task whose MCS budget is exhausted and not yet replenished
                // (it stays queued; it becomes eligible again at its period boundary,
                // which sc_tick refreshes each tick).
                let sc_blocked = t < MAX_TASKS
                    && task(t).sc_period != 0
                    && task(t).sc_remaining == 0;
                if sc_blocked {
                    continue;
                }
                let p = if t < MAX_TASKS { task(t).prio as u16 } else { u16::MAX };
                if p < best_prio {
                    best_prio = p;
                    best = k;
                    found = true;
                }
            }
            if !found {
                // Every queued task is budget-blocked right now. Return idle; run()
                // detects this ("runnable but none pickable") and waits for the timer
                // to replenish a budget (sc_tick), rather than spinning.
                return 0;
            }
            let tid = RQ[c][best];
            // remove index `best` (shift left the tail)
            for k in (best + 1)..len { RQ[c][k - 1] = RQ[c][k]; }
            RQ_LEN[c].0 = len - 1;
            RQ_ATOMIC[c].0.store(len - 1, Ordering::Release);
            if tid < MAX_TASKS && task(tid).state == ST_RUNNABLE { return tid; }
        }
    }
}

/// Enqueue a task onto the queue for its pinned core. Caller holds SCHED.
fn rq_enqueue_locked(tid: usize) {
    let cpu = task(tid).pref_cpu as usize;
    rq_push_locked(cpu, tid);
}

/// Choose the next task for THIS core. Caller MUST hold `sync::SCHED`
/// (`schedule()` does), so this must not take the lock again.
fn pick_next(from: usize) -> usize {
    let me = crate::smp::this_cpu() as u8;
    let next = rq_pop_locked(me as usize);
    if next != 0 {
        return next;
    }
    let idle_kctx = unsafe { IDLE_KCTX[crate::smp::this_cpu() & (MAX_CORES - 1)] };
    if idle_kctx != 0 {
        return 0;
    }
    from
}

/// Type of the saved switch data produced under the scheduler lock and consumed by
/// `switch_context` AFTER the lock is released.
type SwitchSet = (*mut u64, u64, *mut u8, *const u8, SwitchMeta);

/// Prepare a direct context switch to `next` while the caller ALREADY holds
/// `sync::SCHED`. Returns the data `switch_context` needs (to be invoked after the
/// lock is released), or `None` if no switch is needed (prev == next). Factored out
/// so a fastpath that has already taken the lock (deliver + switch) does so in a
/// SINGLE critical section instead of dropping and re-acquiring it.
fn switch_prep_locked(next: usize, keep_prev: bool) -> Option<SwitchSet> {
    let me = crate::smp::this_cpu();
    let c = me & (MAX_CORES - 1);
    let prev = cur();
    if prev == next {
        return None;
    }
    if keep_prev && prev != 0 && task(prev).state == ST_RUNNABLE {
        rq_enqueue_locked(prev);
    }
    unsafe {
        CUR_BY_CORE[c].0 = next;
        let (new_cr3, new_pcid, ntop) = if next == 0 {
            (IDLE_CR3[c], 0u16, task(0).kstack_top)
        } else {
            let n = task(next);
            (n.cr3, n.pcid, n.kstack_top)
        };
        let meta = SwitchMeta {
            cr3: if new_cr3 != 0 { paging::cr3_value(new_cr3, new_pcid) } else { 0 },
            tss_rsp0_addr: gdt::tss_rsp0_addr(me),
            gs_rsp_addr: crate::smp::gs_rsp_addr(me),
            kstack_top: ntop,
            fpu_flags: (if prev != 0 && task(prev).fpu_disabled { 1 } else { 0 })
                     | (if next != 0 && task(next).fpu_disabled { 2 } else { 0 }),
        };
        let new_rsp = if next == 0 { IDLE_KCTX[c] } else { task(next).kctx };
        let old_slot = if prev == 0 { &mut IDLE_KCTX[c] as *mut u64 }
                       else { &mut task_mut(prev).kctx as *mut u64 };
        let old_fpu = if prev == 0 { &mut IDLE_FPU[c] as *mut FpuArea as *mut u8 }
                      else { &mut task_mut(prev).fpu as *mut FpuArea as *mut u8 };
        let new_fpu = if next == 0 { &IDLE_FPU[c] as *const FpuArea as *const u8 }
                      else { &task(next).fpu as *const FpuArea as *const u8 };
        Some((old_slot, new_rsp, old_fpu, new_fpu, meta))
    }
}

/// Direct context switch to a SPECIFIC task `next` (IPC fastpath). Unlike
/// `schedule()`, this does not scan the run-queue — the caller already knows the
/// peer to run. `prev` is left RUNNABLE and (if `keep_prev`) re-enqueued so it
/// resumes later. Lock is released before the switch (never held across it).
/// Returns after `next` later yields/blocks/exits and this task is rescheduled.
fn switch_to(next: usize, keep_prev: bool) {
    let switch = {
        let _l = crate::sync::sched_lock();
        switch_prep_locked(next, keep_prev)
    };
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
    }
}

/// Save the current task's context and switch to the next runnable task on THIS
/// core. The scheduler lock protects the shared task table for the pick/update
/// critical section only — it is RELEASED before switch_context (a suspended
/// outgoing context must not hold the lock). The outgoing task, if still
/// RUNNABLE, is re-enqueued so yield/preemption never lose it.
pub fn schedule() {
    let me = crate::smp::this_cpu();
    let c = me & (MAX_CORES - 1);
    let mut switch: Option<(*mut u64, u64, *mut u8, *const u8, SwitchMeta)> = None;
    {
        let _l = crate::sync::sched_lock();
        let prev = cur();
        // The running task was popped when it was last chosen. If it is still
        // RUNNABLE — a voluntary yield, or a timer preemption (state untouched) —
        // put it back so it can be scheduled again and is never lost.
        if prev != 0 && task(prev).state == ST_RUNNABLE {
            rq_enqueue_locked(prev);
        }
        let next = pick_next(prev);
        if next != prev {
            unsafe {
                CUR_BY_CORE[c].0 = next;
                // Idle (task 0) uses this core's saved idle CR3, NOT TASKS[0].cr3:
                // TASKS[0].cr3 is only meaningful on the BSP (set by run()); on an
                // AP it is 0, and loading CR3=0 would fault. Each core has its own
                // idle address space recorded in IDLE_CR3.
                let (new_cr3, new_pcid, ntop) = if next == 0 {
                    (IDLE_CR3[c], 0u16, task(0).kstack_top)
                } else {
                    let n = task(next);
                    (n.cr3, n.pcid, n.kstack_top)
                };
                let meta = SwitchMeta {
                    cr3: if new_cr3 != 0 { paging::cr3_value(new_cr3, new_pcid) } else { 0 },
                    tss_rsp0_addr: gdt::tss_rsp0_addr(me),
                    gs_rsp_addr: crate::smp::gs_rsp_addr(me),
                    kstack_top: ntop,
                    fpu_flags: (if prev != 0 && task(prev).fpu_disabled { 1 } else { 0 })
                             | (if next != 0 && task(next).fpu_disabled { 2 } else { 0 }),
                };
                let new_rsp = if next == 0 { IDLE_KCTX[c] } else { task(next).kctx };
                let old_slot = if prev == 0 { &mut IDLE_KCTX[c] as *mut u64 }
                               else { &mut task_mut(prev).kctx as *mut u64 };
                let old_fpu = if prev == 0 { &mut IDLE_FPU[c] as *mut FpuArea as *mut u8 }
                              else { &mut task_mut(prev).fpu as *mut FpuArea as *mut u8 };
                let new_fpu = if next == 0 { &IDLE_FPU[c] as *const FpuArea as *const u8 }
                              else { &task(next).fpu as *const FpuArea as *const u8 };
                switch = Some((old_slot, new_rsp, old_fpu, new_fpu, meta));
            }
        }
    }
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
    }
}

/// Timer-tick preemption. Only preempt when the CPU was running user code
/// (cs&3==3); preempting inside a kernel syscall risks re-entrancy since the
/// interrupted context would resume mid-lock. `from_user` tells us which.
pub fn preempt(from_user: bool) {
    if !SCHED_ACTIVE.load(Ordering::Relaxed) || !from_user {
        return;
    }
    // Don't schedule on a core whose per-CPU scheduler state isn't set up yet.
    let me = crate::smp::this_cpu();
    if me != 0 && !AP_READY[me & (MAX_CORES - 1)].0.load(Ordering::Relaxed) {
        return;
    }
    PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
    schedule();
}

/// Kill the current task and reschedule away (never returns to it).
/// Remove `tid` from any endpoint wait-queue it might be sitting in (called when
/// a task dies so a later peer can't wake a dead task). Caller holds SCHED.
fn dequeue_from_eps_locked(tid: usize) {
    unsafe {
        for e in EPS.iter_mut() {
            e.senders.remove(tid);
            e.receivers.remove(tid);
        }
    }
}

pub fn kill_current() -> ! {
    {
        let _l = crate::sync::sched_lock();
        let c = cur();
        if c != 0 {
            TASKS_EXITED.fetch_add(1, Ordering::SeqCst);
            // `c` is RUNNING (we are it), so it is on NO endpoint queue — a blocked
            // task is the only kind enqueued. Skipping the all-endpoints scan avoids
            // mutating other cores' endpoint queues under this core's lock.
            task_mut(c).state = ST_DEAD;
        }
    }
    schedule();
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}

/// Set `child`'s supervisor to `sup` with the fault `Notification` cap at slot
/// `notif_slot`. A later fault in `child` is then reported to `sup` (which owns
/// that notification cap) instead of the kernel killing `child`. Returns true on
/// success. The child must be alive; -1 in `notif_slot` clears the supervisor.
pub fn set_supervisor(child: usize, sup: usize, notif_slot: i16) -> bool {
    if child == 0 || child >= MAX_TASKS || sup == 0 || sup >= MAX_TASKS {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    if task(child).state == ST_UNUSED {
        return false;
    }
    task_mut(child).sup_tid = sup as i16;
    task_mut(child).sup_notif = notif_slot;
    true
}

/// Handle a fatal fault taken by the current task. If it has a supervisor, park
/// it in ST_FAULTED, record the fault, and signal the supervisor's notification
/// (so the supervisor can inspect and kill/resume it). Otherwise kill it as
/// before. Never returns if the task is killed; returns to the caller if the
/// caller is not the faulted task's context (we always kill/park the *current*
/// task here, so it never returns to it).
pub fn fault_current(addr: u64, rip: u64, err: u64) {
    let c = cur();
    let mut delegated = false;
    if c != 0 {
        let _l = crate::sync::SCHED.lock();
        let sup = task(c).sup_tid;
        let nslot = task(c).sup_notif;
        if sup >= 0 && nslot >= 0 {
            // Resolve the notification id in the SUPERVISOR's cap table.
            if let Some(nc) = task(sup as usize).caps.get(nslot as usize) {
                if let crate::cap::ObjKind::Notification(nid) = nc.kind {
                    dequeue_from_eps_locked(c);
                    let t = task_mut(c);
                    t.state = ST_FAULTED;
                    t.fault_addr = addr;
                    t.fault_rip = rip;
                    t.fault_err = err;
                    // Signal the supervisor's notification and wake it if it is
                    // already waiting (we hold the scheduler lock, so do the wake
                    // inline rather than through sched::notify which re-locks).
                    if let Some(w) = crate::object::notify(nid) {
                        let st = task_mut(w);
                        if st.state == ST_BLOCKED {
                            st.state = ST_RUNNABLE;
                            rq_enqueue_locked(w);
                        }
                    }
                    delegated = true;
                }
            }
        }
    }
    if delegated {
        // Park: switch to another task. If the supervisor later resumes us, this
        // returns and we fall back through the trap handler to `iretq`, which
        // re-executes the faulting instruction now that memory is fixed.
        schedule();
        return;
    }
    // No supervisor: kill only this task (the system keeps running).
    {
        let _l = crate::sync::SCHED.lock();
        if c != 0 {
            TASKS_EXITED.fetch_add(1, Ordering::SeqCst);
            dequeue_from_eps_locked(c);
            task_mut(c).state = ST_DEAD;
        }
    }
    schedule();
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}

/// Read fault info of a parked ST_FAULTED task: (addr, rip, err). Returns false
/// if the task is not currently faulted.
pub fn fault_info(tid: usize) -> Option<(u64, u64, u64)> {
    if tid == 0 || tid >= MAX_TASKS {
        return None;
    }
    let t = task(tid);
    if t.state == ST_FAULTED {
        Some((t.fault_addr, t.fault_rip, t.fault_err))
    } else {
        None
    }
}

/// Kill a specific task on behalf of a supervisor. Works whether the target is
/// running, blocked, or ST_FAULTED. If it is the current task this returns; the
/// caller must not rely on continuing to run it. Returns true if it was live.
pub fn kill_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_UNUSED || t.state == ST_DEAD {
        return false;
    }
    TASKS_EXITED.fetch_add(1, Ordering::SeqCst);
    dequeue_from_eps_locked(tid);
    t.exit_code = t.exit_code.wrapping_add(0); // keep any recorded code
    // Liveness: if this task had RECEIVED a Call and not yet replied, the caller
    // is blocked awaiting a reply that will never come. The one-shot binding names
    // exactly that caller; wake it with CALL_STATUS_PEER_DIED so its Call returns
    // an error instead of blocking forever (a destroyed server fails its pending
    // reply, seL4-style). Capture before clearing the binding.
    let orphan = t.pending_reply_to;
    t.pending_reply_to = -1;
    t.pending_reply_ep = 0;
    // Also fail any senders still queued on this task's endpoints: nobody will
    // ever receive them now. We can't attribute an endpoint to a task directly,
    // but a queued sender blocked on an endpoint whose only server just died would
    // hang; we conservatively fail senders that are BLK_CALL waiting on an endpoint
    // we can resolve — see fail_queued_senders below (bounded, by reply_ep).
    let was_ep = t.blk_ep;
    let _ = was_ep;
    t.state = ST_DEAD;
    if orphan >= 0 {
        let caller = orphan as usize;
        let ct = task_mut(caller);
        if ct.state == ST_BLOCKED && ct.blk_kind == BLK_CALL {
            ct.call_status = CALL_STATUS_PEER_DIED;
            ct.result = u64::MAX;
            ct.blk_kind = 0;
            ct.state = ST_RUNNABLE;
            rq_enqueue_locked(caller);
        }
    }
    true
}

/// Resume a parked ST_FAULTED task: make it runnable again (e.g. after the
/// supervisor fixed the memory it needed). The task restarts at the faulting
/// instruction (RIP is unchanged — #PF/#GP faults are restartable). Returns true
/// if the task was faulted.
pub fn resume_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_FAULTED {
        return false;
    }
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    rq_enqueue_locked(tid);
    true
}

/// Reclaim address spaces of dead tasks whose CR3 is not the currently active
/// one. Called from a safe context (the idle loop) so we never free page tables
/// the CPU is actively using.
pub fn reclaim_dead() {
    let active = paging::read_cr3();
    let _l = crate::sync::SCHED.lock();
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        if t.state == ST_DEAD && t.cr3 != 0 && t.cr3 != active {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            free_kstack(t.kstack_phys);
            t.cr3 = 0;
            t.pcid = 0;
            t.kstack_phys = 0;
            t.state = ST_UNUSED;
            t.caps = CapTable::new();
        }
    }
}

/// Mark the current task blocked. Caller MUST hold `sync::SCHED`.
fn block_current(ep: u64, kind: u8) {
    let c = cur();
    task_mut(c).state = ST_BLOCKED;
    task_mut(c).blk_ep = ep;
    task_mut(c).blk_kind = kind;
}

/// Wake a blocked task. Caller MUST hold `sync::SCHED`.
fn wake(tid: usize) {
    let t = task_mut(tid);
    if t.state == ST_BLOCKED {
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
    }
}

// ---- Endpoints: message-passing rendezvous with WAITING QUEUES ----
// (seL4-style) Each endpoint keeps a queue of blocked senders and a queue of
// blocked receivers. A send meets the oldest waiting receiver (direct rendezvous)
// or, if none, queues the sender; a receive meets the oldest queued sender or
// queues the receiver. Messages are multi-word and live in the *sending task's*
// TCB (like seL4 message registers), so concurrent senders never overwrite each
// other. The old design had a single sender+receiver slot (a second concurrent
// sender corrupted/lost the first) — this removes that hack.
const MAX_EP: usize = 256;
pub const MAX_XFER_CAPS: usize = 4;
/// Words carried per IPC message (excludes transferred capabilities).
pub const MSG_WORDS: usize = 8;
/// Max tasks that can be simultaneously queued on one direction of an endpoint.
/// A core can never have more waiting tasks than MAX_TASKS, so this is safe.
const WAIT_MAX: usize = MAX_TASKS;

#[derive(Clone, Copy)]
pub struct CapXfer {
    pub caps: [Cap; MAX_XFER_CAPS],
    pub n: usize,
}
impl CapXfer {
    pub const fn empty() -> Self {
        CapXfer { caps: [crate::cap::EMPTY_CAP; MAX_XFER_CAPS], n: 0 }
    }
    pub fn push(&mut self, c: Cap) {
        if self.n < MAX_XFER_CAPS {
            self.caps[self.n] = c;
            self.n += 1;
        }
    }
}
const EMPTY_XFER: CapXfer = CapXfer { caps: [crate::cap::EMPTY_CAP; MAX_XFER_CAPS], n: 0 };

/// A multi-word IPC message plus any transferred capabilities.
#[derive(Clone, Copy)]
pub struct Msg {
    pub words: [u64; MSG_WORDS],
    pub len: usize,
    pub xfer: CapXfer,
    /// seL4-style delivery badge: the badge of the endpoint capability the sender
    /// used to address the receiver. Lets one server endpoint demultiplex many
    /// clients (each client is granted a distinctly-badged cap to the same ep).
    pub badge: u64,
    /// One-shot reply capability: when this message came from a `Call`, `reply_to`
    /// is the caller's tid and `reply_ep` the caller's reply endpoint. The
    /// receiver replies with SYS_REPLY (no endpoint argument) — it can ONLY reply
    /// to this caller, never to an arbitrary endpoint. -1 if not a Call.
    pub reply_to: i16,
    pub reply_ep: u64,
}
impl Msg {
    pub const fn empty() -> Self {
        Msg { words: [0; MSG_WORDS], len: 0, xfer: EMPTY_XFER, badge: 0, reply_to: -1, reply_ep: 0 }
    }
    pub fn one(word: u64) -> Self {
        let mut w = [0u64; MSG_WORDS];
        w[0] = word;
        Msg { words: w, len: 1, xfer: EMPTY_XFER, badge: 0, reply_to: -1, reply_ep: 0 }
    }
}

/// Fixed-size FIFO of waiting task ids (a ring). Safe against overflow because a
/// core cannot have more than MAX_TASKS blocked tasks.
#[derive(Clone, Copy)]
struct WaitQ {
    tids: [usize; WAIT_MAX],
    head: usize,
    len: usize,
}
impl WaitQ {
    const fn new() -> Self { WaitQ { tids: [usize::MAX; WAIT_MAX], head: 0, len: 0 } }
    fn push(&mut self, tid: usize) {
        if self.len >= WAIT_MAX { return; }
        let idx = (self.head + self.len) % WAIT_MAX;
        self.tids[idx] = tid;
        self.len += 1;
    }
    fn pop(&mut self) -> Option<usize> {
        if self.len == 0 { return None; }
        let tid = self.tids[self.head];
        self.head = (self.head + 1) % WAIT_MAX;
        self.len -= 1;
        Some(tid)
    }
    fn is_empty(&self) -> bool { self.len == 0 }
    fn remove(&mut self, tid: usize) {
        let mut w = 0usize;
        let n = self.len;
        for k in 0..n {
            let src = (self.head + k) % WAIT_MAX;
            let t = self.tids[src];
            if t != tid {
                let dst = (self.head + w) % WAIT_MAX;
                self.tids[dst] = t;
                w += 1;
            }
        }
        self.len = w;
    }
}

#[derive(Clone, Copy)]
struct Endpoint {
    senders: WaitQ,   // tasks blocked trying to send
    receivers: WaitQ, // tasks blocked trying to receive
}
const EMPTY_EP: Endpoint = Endpoint { senders: WaitQ::new(), receivers: WaitQ::new() };
static mut EPS: [Endpoint; MAX_EP] = [EMPTY_EP; MAX_EP];
/// Which EPS slots are owned by dynamically-created Endpoint objects (so their
/// ids' live in a high range but their rendezvous key is a small EPS slot).
static mut EP_OWNED: [bool; MAX_EP] = [false; MAX_EP];

/// Allocate a free EPS slot for a dynamically-created Endpoint object. Slots
/// 0..192 are reserved for the kernel/test's static endpoint numbering (current
/// static use tops out at 131), so a fresh object endpoint can never alias one.
pub fn alloc_ep_slot() -> Option<usize> {
    let _l = crate::sync::SCHED.lock();
    unsafe {
        for s in 192..MAX_EP {
            let slot = EP_OWNED.as_mut_ptr().add(s);
            if !*slot {
                *slot = true;
                EPS[s] = EMPTY_EP;
                return Some(s);
            }
        }
    }
    None
}

/// Release an EPS slot when its Endpoint object is destroyed.
pub fn free_ep_slot(slot: usize) {
    if slot < 192 || slot >= MAX_EP {
        return;
    }
    let _l = crate::sync::SCHED.lock();
    unsafe {
        EPS[slot] = EMPTY_EP;
        *EP_OWNED.as_mut_ptr().add(slot) = false;
    }
}

fn ep(idx: u64) -> &'static mut Endpoint {
    // Endpoints are keyed by their rendezvous slot (< MAX_EP). Static endpoints
    // use small ids directly; a dynamically-created Endpoint object (high id) is
    // resolved to the EPS slot allocated at creation. Modulo would alias slots.
    let key = resolve_ep(idx);
    let i = (key as usize).min(MAX_EP - 1);
    unsafe { &mut EPS[i] }
}

/// Map a small logical endpoint id (used only by the kernel self-tests) to a
/// real Endpoint OBJECT id, creating and caching it on first use. Archived with
/// the self-test snapshot: the product path never calls this (no numeric ids).
pub fn ep_for(logical: u64) -> u64 {
    if logical >= 1024 { return logical; } // already an object id (or sentinel)
    static mut EPFOR: [u64; 1024] = [0u64; 1024];
    unsafe {
        let slot = &mut EPFOR[logical as usize];
        if *slot == 0 {
            *slot = crate::object::create(crate::object::ObjType::Endpoint).unwrap_or(u64::MAX);
        }
        *slot
    }
}

/// Resolve an IPC endpoint argument from user space to its rendezvous key. The
/// kernel/test's static endpoints use small numbers (used directly); a
/// dynamically-created Endpoint object has a high id (>= OBJ_ID_BASE) and is
/// mapped to its allocated EPS slot. Calls from the kernel/test path (already
/// small) pass through unchanged.
pub fn resolve_ep(idx: u64) -> u64 {
    // seL4 model: an endpoint argument is ALWAYS an Endpoint-object id, resolved
    // to its EPS rendezvous slot. There are no legacy numeric endpoint ids.
    match crate::object::endpoint_slot(idx) {
        Some(s) => s as u64,
        None => u64::MAX, // unknown endpoint -> never matches a valid slot (cap check fails)
    }
}

/// Check that `tid` holds a capability for endpoint `idx` with `need` rights.
/// The badge of the sender's endpoint capability for `idx` (0 if none). Used as
/// the delivery badge so a receiver can identify the sender of a message on a
/// shared endpoint (seL4-style).
fn ep_cap_badge(tid: usize, idx: u64) -> u64 {
    // O(1): the cap table maintains an endpoint-key -> badge index (maintained on
    // mutation), so the send path reads the delivery badge with a single lookup
    // instead of scanning the slot table.
    let key = resolve_ep(idx) as usize;
    task(tid).caps.ep_badge_of(key)
}

fn check_ep_cap(tid: usize, idx: u64, need: Rights) -> bool {
    // O(1): the cap table maintains an endpoint-key -> rights index (rebuilt on
    // mutation), so authorization is a single lookup rather than a linear scan of
    // all slots — the CNode-style fast path.
    let want_key = resolve_ep(idx) as usize;
    task(tid).caps.ep_rights_has(want_key, need)
}

/// Install a set of transferred caps into a task's table; record the first slot.
fn install_xfer(tid: usize, xfer: &CapXfer, from: usize) {
    let rt = task_mut(tid);
    let mut first = -1i16;
    for i in 0..xfer.n {
        let c = xfer.caps[i];
        if c.kind == ObjKind::Empty {
            continue;
        }
        if let Some(slot) = rt.caps.mint(c.kind, c.rights, from as u64) {
            if first < 0 {
                first = slot as i16;
            }
            if c.kind == ObjKind::Endpoint(3) {
                LAST_RECV_TRANSFER_OK.store(true, Ordering::SeqCst);
            }
        }
        CAPS_TRANSFERRED.fetch_add(1, Ordering::SeqCst);
    }
    if first >= 0 {
        rt.last_recv_slot = first;
        rt.has_cap = true;
    }
}

/// send(ep, word, optional single cap). Blocks until a receiver arrives.
pub fn send(tid: usize, idx: u64, word: u64, cap: Option<Cap>) {
    let mut m = Msg::one(word);
    if let Some(c) = cap {
        m.xfer.caps[0] = c;
        m.xfer.n = 1;
    }
    send_words(tid, idx, m);
}

/// send with up to MAX_XFER_CAPS capabilities attached. Blocks until a receiver.
pub fn send_multi(tid: usize, idx: u64, word: u64, xfer: CapXfer) {
    let mut m = Msg::one(word);
    m.xfer = xfer;
    send_words(tid, idx, m);
}

/// Deliver `msg` from `from` into `rid`'s result slots (capped by how many words
/// the receiver asked for) and install any transferred capabilities.
fn deliver(from: usize, rid: usize, msg: &Msg) {
    let want = task(rid).msg_nwords;
    let take = if want == 0 { msg.len } else { core::cmp::min(want, msg.len) };
    let rt = task_mut(rid);
    for i in 0..take {
        rt.msg.words[i] = msg.words[i];
    }
    rt.msg.len = take;
    rt.result = if take > 0 { rt.msg.words[0] } else { 0 };
    rt.last_badge = msg.badge;
    // Install the one-shot reply binding ONLY for an incoming Call (reply_to >= 0).
    // A plain send (reply_to < 0: e.g. a server's nested IPC to a driver) must NOT
    // clear the pending Call reply: the server may be mid-Call doing nested
    // send/recv yet still owes the original caller a reply. (seL4 keeps the reply
    // capability in the thread context across such nesting.)
    if msg.reply_to >= 0 {
        rt.pending_reply_to = msg.reply_to;
        rt.pending_reply_ep = msg.reply_ep;
    }
    if msg.xfer.n > 0 {
        install_xfer(rid, &msg.xfer, from);
    }
}

/// Send a multi-word message: direct-handoff to the oldest waiting receiver, or
/// queue this sender (payload stays in its own TCB — concurrent senders don't
/// overwrite each other). Blocks until a receiver rendezvouses.
pub fn send_words(tid: usize, idx: u64, msg: Msg) {
    if !check_ep_cap(tid, idx, Rights::SEND) {
        serial::write_str("[mk]   IPC denied: no SEND cap for ep ");
        serial::write_u64(idx);
        serial::write_str("\n");
        kill_current();
    }
    // Capture the badge of the endpoint capability this sender used. The badge
    // was attached when the server (or init) granted the client its cap, so the
    // receiver can demultiplex many clients sharing one endpoint.
    let mut msg = msg;
    msg.badge = ep_cap_badge(tid, idx);
    let mut switch = None;
    {
        let _l = crate::sync::sched_lock();
        let e = ep(idx);
        if let Some(rid) = e.receivers.pop() {
            // FASTPATH: a receiver is already blocked. Deliver the message and
            // hand the CPU straight to it instead of blocking + rescheduling.
            deliver(tid, rid, &msg);
            task_mut(rid).state = ST_RUNNABLE; // runnable, not enqueued (direct)
            bump_ipc_msg();
            bump_ipc_fast();
            // Prepare the hand-off to the receiver in the SAME critical section we
            // delivered in — one lock acquisition instead of two (halves this
            // core's global-lock traffic, the cost that serializes cores).
            switch = switch_prep_locked(rid, true);
        } else {
            // No receiver waiting: park the sender with its payload in its TCB.
            task_mut(tid).msg = msg;
            task_mut(tid).msg_nwords = msg.len;
            e.senders.push(tid);
            block_current(idx, 1);
        }
    }
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        // Direct hand-off: run the receiver now; this sender resumes (RUNNABLE,
        // re-enqueued by switch_prep) when the receiver later yields/blocks/exits.
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
        return;
    }
    schedule();
    bump_ipc_msg();
}

/// recv(ep, nwords) -> first word. Blocks until a sender arrives; the full
/// message (up to `nwords`) and any transferred caps land in this task's TCB.
pub fn recv(tid: usize, idx: u64) -> u64 {
    recv_words(tid, idx, 1)
}

/// Multi-word receive: waits for a sender, copies up to `nwords` words into the
/// caller's TCB, returns the first word. `MSG_WORDS` is the max.
pub fn recv_words(tid: usize, idx: u64, nwords: usize) -> u64 {
    if !check_ep_cap(tid, idx, Rights::RECV) {
        serial::write_str("[mk]   IPC denied: no RECV cap for ep ");
        serial::write_u32(idx as u32);
        serial::write_str("\n");
        kill_current();
    }
    {
        let _l = crate::sync::sched_lock();
        let e = ep(idx);
        if let Some(sid) = e.senders.pop() {
            // FASTPATH: a sender is already queued; take its message inline.
            let m = task(sid).msg;
            deliver(sid, tid, &m);
            // A plain sender is unblocked once its message is accepted. A CALLER
            // (BLK_CALL) must NOT be woken here: it is waiting for the REPLY, not
            // for its request to be accepted. Waking it would make call_expect
            // return an empty result (the first-calls-return-0 bug).
            if task(sid).blk_kind != BLK_CALL {
                wake(sid);
            }
            bump_ipc_msg();
            bump_ipc_fast();
            return task(tid).result;
        }
        // No sender waiting: park the receiver, recording how many words it wants.
        task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
        e.receivers.push(tid);
        block_current(idx, 2);
    }
    schedule();
    bump_ipc_msg();
    task(tid).result
}

/// The full message received by `tid` (after a `recv_words`) into `out`.
pub fn recv_message(tid: usize, out: &mut Msg) -> usize {
    let t = task(tid);
    let n = t.msg.len;
    for i in 0..n { out.words[i] = t.msg.words[i]; }
    out.len = n;
    n
}

/// Non-blocking multi-word receive attempt (seL4-style "poll"). Returns the number
/// of words copied (0 if no sender is currently waiting). Never blocks, so a server
/// can multiplex several endpoints + notifications in one loop.
pub fn try_recv_words(tid: usize, idx: u64, out: &mut Msg, nwords: usize) -> usize {
    if !check_ep_cap(tid, idx, Rights::RECV) {
        return 0;
    }
    let _l = crate::sync::sched_lock();
    let e = ep(idx);
    if let Some(sid) = e.senders.pop() {
        let m = task(sid).msg;
        // Set how many words THIS receiver wants BEFORE deliver() copies — otherwise
        // deliver() caps the copy to a stale msg_nwords (e.g. 1 from a prior recv),
        // truncating a multi-word session request (op, args, buflen) to just op.
        task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
        deliver(sid, tid, &m);
        if task(sid).blk_kind != BLK_CALL {
            wake(sid);
        }
        bump_ipc_msg();
        bump_ipc_fast();
        let n = task(tid).msg.len.min(nwords).min(MSG_WORDS);
        for i in 0..n { out.words[i] = task(tid).msg.words[i]; }
        out.len = n;
        return n;
    }
    0
}

/// seL4-style `Call`: atomically (1) register this task as the sole waiting
/// receiver on `reply_ep`, (2) send `msg` on `send_ep`, (3) block for the reply
/// on `reply_ep`. The server answers with a plain `send(reply_ep, ...)`, which —
/// because we pre-registered — hits the send fastpath and hands the result back
/// directly. This collapses a request+reply (2 syscalls + 2 send/recv + 2
/// scheduler round-trips) into one call and one direct hand-off.
/// Returns the first reply word.
pub fn call(tid: usize, send_ep: u64, reply_ep: u64, msg: Msg) -> u64 {
    call_expect(tid, send_ep, reply_ep, msg, 1)
}

/// Reply to the caller of the last received `Call` via the installed one-shot
/// reply binding. Takes NO endpoint argument: the server cannot choose an
/// arbitrary destination (seL4 reply-capability guarantee — no confused deputy).
/// Consumes the binding (single use). Returns true if a reply binding was present
/// and delivered; false if there was no pending call to reply to.
pub fn reply(tid: usize, word: u64) -> bool {
    let mut msg = Msg::one(word);
    let mut target: i16 = -1;
    let mut rep_ep: u64 = 0;
    {
        let _l = crate::sync::sched_lock();
        let t = task_mut(tid);
        target = t.pending_reply_to;
        rep_ep = t.pending_reply_ep;
        // Consume the binding: a second reply has nowhere to go.
        t.pending_reply_to = -1;
        t.pending_reply_ep = 0;
        if target < 0 {
            return false;
        }
        // Remove the caller from the reply endpoint's receiver queue (it was
        // pre-registered by call_expect) since we deliver directly, avoiding a
        // stale queue entry.
        let caller = target as usize;
        ep(rep_ep).receivers.remove(caller);
        // Deliver straight into the waiting caller's reply slot and wake it.
        msg.badge = 0;
        msg.reply_to = -1;
        deliver(tid, caller, &msg);
        let ct = task_mut(caller);
        if ct.state == ST_BLOCKED && ct.blk_kind == BLK_CALL {
            ct.state = ST_RUNNABLE;
            rq_enqueue_locked(caller);
        }
    }
    bump_ipc_msg();
    true
}

/// seL4-style `ReplyRecv`: reply to the caller of the last `Call` (consuming the
/// one-shot binding) AND block waiting for the next message on `recv_ep`, in a
/// single syscall. This is the exact seL4 server fastpath: a request/reply
/// ping-pong costs two syscalls total (client Call, server ReplyRecv), not three.
/// If the caller is still blocked awaiting the reply we hand off to it directly
/// (no extra scheduling round); if a new sender is already queued on `recv_ep` we
/// take it inline and continue without blocking. Returns the first word of the
/// next message (or the reply word only if there is no pending call).
pub fn reply_recv(tid: usize, recv_ep: u64, word: u64, nwords: usize) -> u64 {
    if !check_ep_cap(tid, recv_ep, Rights::RECV) {
        serial::write_str("[mk]   ReplyRecv denied: no RECV cap for ep ");
        serial::write_u64(recv_ep);
        serial::write_str("\n");
        kill_current();
    }
    let mut m = Msg::one(word);
    let mut switch = None;
    {
        let _l = crate::sync::sched_lock();
        // 1) Deliver the reply to the caller of the last Call (if any), direct.
        let t = task_mut(tid);
        let target = t.pending_reply_to;
        let rep_ep = t.pending_reply_ep;
        t.pending_reply_to = -1;
        t.pending_reply_ep = 0;
        let mut handoff: Option<usize> = None;
        if target >= 0 {
            let caller = target as usize;
            ep(rep_ep).receivers.remove(caller);
            m.badge = 0;
            m.reply_to = -1;
            deliver(tid, caller, &m);
            let ct = task_mut(caller);
            if ct.state == ST_BLOCKED && ct.blk_kind == BLK_CALL {
                // Hand off to the caller so its Call returns immediately.
                ct.state = ST_RUNNABLE;
                handoff = Some(caller);
            }
        }
        // 2) Prepare to receive the next request. ALWAYS park ourselves as a
        // receiver on recv_ep (even when we hand off to the caller): the caller's
        // next Call will find us queued and hand straight back. If a sender is
        // already waiting we take it inline and skip the park.
        let mut taken: Option<u64> = None;
        {
            let e = ep(recv_ep);
            if let Some(sid) = e.senders.pop() {
                let sm = task(sid).msg;
                deliver(sid, tid, &sm);
                wake(sid);
                bump_ipc_fast();
                taken = Some(task(tid).result);
            } else {
                task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
                ep(recv_ep).receivers.push(tid);
                block_current(recv_ep, 2);
            }
        }
        if taken.is_none() && handoff.is_some() {
            // Prepare the hand-off to the caller in THIS critical section (one
            // lock acquisition instead of two). We are parked as a receiver and
            // blocked, so keep_prev=false does not re-enqueue us.
            switch = switch_prep_locked(handoff.unwrap(), false);
        }
        if let Some(w) = taken {
            bump_ipc_msg();
            return w; // got the next request inline; continue without switching
        }
    }
    bump_ipc_msg();
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        // We are parked as a receiver on recv_ep and blocked; run the caller so
        // its Call returns. Its next Call finds us in recv_ep and hands back.
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
        return task(tid).result;
    }
    schedule();
    task(tid).result
}

/// Whether the last received message is an unanswered `Call` (has a reply binding).
pub fn has_pending_reply(tid: usize) -> bool {
    task(tid).pending_reply_to >= 0
}

/// Why the last Call returned: CALL_STATUS_OK (a real reply), or
/// CALL_STATUS_PEER_DIED / CALL_STATUS_TIMEOUT (the kernel synthesized an error
/// because the server died or the deadline elapsed). The result word is u64::MAX
/// in the error cases, so callers must check the status to tell it from data.
pub fn call_status_of(tid: usize) -> u32 {
    task(tid).call_status
}

/// Like `call`, but declares how many reply words the caller wants (the reply is
/// truncated to this; use MSG_WORDS for the full multi-word reply).
pub fn call_expect(tid: usize, send_ep: u64, reply_ep: u64, msg: Msg, reply_words: usize) -> u64 {
    call_expect_timeout(tid, send_ep, reply_ep, msg, reply_words, 0)
}

/// Like `call_expect`, but with a timeout in timer ticks (0 = block until the peer
/// replies or dies). On expiry or peer death the Call returns u64::MAX and
/// `call_status_of()` reports why (CALL_STATUS_TIMEOUT / CALL_STATUS_PEER_DIED).
pub fn call_expect_timeout(
    tid: usize,
    send_ep: u64,
    reply_ep: u64,
    msg: Msg,
    reply_words: usize,
    timeout_ticks: u64,
) -> u64 {
    if !check_ep_cap(tid, send_ep, Rights::SEND) || !check_ep_cap(tid, reply_ep, Rights::RECV) {
        serial::write_str("[mk]   Call denied: missing cap\n");
        kill_current();
    }
    // Stamp the message with a one-shot reply binding: the server can only reply
    // to *this* caller on *this* reply endpoint (seL4 reply-capability model).
    let mut msg = msg;
    msg.reply_to = tid as i16;
    msg.reply_ep = reply_ep;
    // A fresh Call starts in the OK state; the kernel stamps an error status only
    // if the peer dies or the deadline fires before a reply arrives.
    task_mut(tid).call_status = CALL_STATUS_OK;
    task_mut(tid).call_deadline = if timeout_ticks == 0 {
        0
    } else {
        crate::clock::now() + timeout_ticks
    };
    let mut fastpath_to: Option<usize> = None;
    {
        let _l = crate::sync::sched_lock();
        // Pre-register as the reply receiver before sending, so the server's
        // reply (which may happen immediately) finds us queued and can hand off
        // to us directly without blocking. `reply_words` bounds the reply length.
        task_mut(tid).msg_nwords = reply_words;
        {
            let re = ep(reply_ep);
            re.receivers.push(tid);
        }
        let e = ep(send_ep);
        if let Some(rid) = e.receivers.pop() {
            // Server already waiting on the send endpoint: deliver and switch to
            // it directly (the reply will fastpath back to us via reply_ep).
            deliver(tid, rid, &msg);
            task_mut(rid).state = ST_RUNNABLE;
            bump_ipc_msg();
            bump_ipc_fast();
            fastpath_to = Some(rid);
            // Mark ourselves blocked+call now (we're about to be switched out).
            task_mut(tid).state = ST_BLOCKED;
            task_mut(tid).blk_kind = BLK_CALL;
            task_mut(tid).blk_ep = reply_ep;
        } else {
            // Server not yet waiting: queue the message and block as a caller.
            task_mut(tid).msg = msg;
            task_mut(tid).msg_nwords = reply_words;
            e.senders.push(tid);
            task_mut(tid).state = ST_BLOCKED;
            task_mut(tid).blk_kind = BLK_CALL;
            task_mut(tid).blk_ep = reply_ep;
        }
    }
    if let Some(rid) = fastpath_to {
        switch_to(rid, false); // don't re-enqueue self; we're blocked for reply
    } else {
        schedule();
    }
    bump_ipc_msg();
    task(tid).result
}

pub fn exit_current() -> ! {
    kill_current()
}

/// Signal notification `id`: wake the waiter if any. Returns true if consumed a
/// waiting task.
pub fn notify(id: u64) -> bool {
    notify_bits(id, 1)
}
/// Signal notification `id` with `bits`; wake a waiter if any. Returns true if a
/// waiter was woken.
pub fn notify_bits(id: u64, bits: u64) -> bool {
    let _l = crate::sync::SCHED.lock();
    match crate::object::notify_bits(id, bits) {
        Some(w) => {
            let t = task_mut(w);
            if t.state == ST_BLOCKED {
                t.state = ST_RUNNABLE;
                rq_enqueue_locked(w);
            }
            true
        }
        None => false,
    }
}

/// Block until notification `id` is signaled. Returns after waking.
pub fn wait_notification(id: u64) -> u64 {
    {
        let _l = crate::sync::SCHED.lock();
        if let Some(bits) = crate::object::try_consume_nonzero(id) {
            return bits;
        }
        let me = cur();
        crate::object::set_waiter(id, me as i16);
        let t = task_mut(me);
        t.blk_kind = BLK_NOTIFY;
        t.state = ST_BLOCKED;
    }
    schedule();
    // On wake, atomically take the accumulated pending bits.
    let _l = crate::sync::SCHED.lock();
    crate::object::try_consume(id).unwrap_or(0)
}

pub const BLK_NOTIFY: u8 = 5;
pub const BLK_PARK: u8 = 7; // blocked in thread::park()

/// Spawn a child of `parent` from an ELF image. Returns the new tid.
pub fn spawn_child(parent: usize, image: &[u8]) -> Option<usize> {
    let tid = spawn(image)?;
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).parent = parent as i16;
    }
    Some(tid)
}

/// Exit the current task with `code`, wake a waiting parent, reschedule.
pub fn exit_with(code: i64) -> ! {
    let c = cur_tid();
    if code == 0xE0A1 {
        AP_USER_OK.store(true, Ordering::SeqCst);
    }
    {
        let _l = crate::sync::sched_lock();
        if c != 0 {
            TASKS_EXITED.fetch_add(1, Ordering::SeqCst);
            // `c` is RUNNING (we are it): on no endpoint queue, so skip the
            // all-endpoints scan (it would mutate other cores' endpoint queues
            // under this core's lock).
            task_mut(c).exit_code = code;
            task_mut(c).state = ST_DEAD;
            let p = task(c).parent;
            if p >= 0 {
                let pt = task_mut(p as usize);
                if pt.state == ST_BLOCKED && pt.blk_kind == BLK_WAIT {
                    pt.result = code as u64;
                    pt.state = ST_RUNNABLE;
                    rq_enqueue_locked(p as usize);
                }
            }
        }
    }
    schedule();
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}

pub const BLK_WAIT: u8 = 3;
pub const BLK_SLEEP: u8 = 4;
pub const BLK_CALL: u8 = 6; // blocked in a Call() awaiting the reply on its reply ep

/// Block until child `tid` exits; returns its exit code (or 0 if already dead).
pub fn wait(tid: usize) -> i64 {
    if tid == 0 || tid >= MAX_TASKS {
        return -1;
    }
    // If child already exited, collect immediately.
    if task(tid).state == ST_DEAD || task(tid).state == ST_UNUSED {
        return task(tid).exit_code;
    }
    let me = cur();
    {
        let _l = crate::sync::SCHED.lock();
        let t = task_mut(me);
        t.blk_kind = BLK_WAIT;
        t.state = ST_BLOCKED;
    }
    schedule();
    task(me).result as i64
}

/// Yield the CPU to another runnable task.
pub fn yield_now() {
    schedule();
}

/// Sleep for `ticks` timer ticks.
pub fn sleep(ticks: u64) {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        let t = task_mut(me);
        t.waking_at = crate::clock::now() + ticks;
        t.blk_kind = BLK_SLEEP;
        t.state = ST_BLOCKED;
    }
    schedule();
}

/// Called from the timer tick: wake any sleeping tasks whose deadline passed.
pub fn wake_sleepers() {
    let _l = crate::sync::SCHED.lock();
    let now = crate::clock::now();
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        if t.state == ST_BLOCKED && t.blk_kind == BLK_SLEEP && t.waking_at != 0 && now >= t.waking_at {
            t.waking_at = 0;
            t.state = ST_RUNNABLE;
            rq_enqueue_locked(i);
        }
        // Liveness backstop: a Call() that set a deadline and got no reply by then
        // returns CALL_STATUS_TIMEOUT instead of blocking forever. This covers the
        // case where a server is wedged (alive but not replying) or a caller was
        // queued on an endpoint whose server is gone but not yet reclaimed.
        if t.state == ST_BLOCKED && t.blk_kind == BLK_CALL && t.call_deadline != 0 && now >= t.call_deadline {
            t.call_deadline = 0;
            t.call_status = CALL_STATUS_TIMEOUT;
            t.result = u64::MAX;
            t.blk_kind = 0;
            // Drop our stale reply-receiver registration so a late reply can't be
            // mis-delivered into a now-runnable task.
            let rep_ep = t.blk_ep;
            if rep_ep != 0 {
                ep(rep_ep).receivers.remove(i);
            }
            t.state = ST_RUNNABLE;
            rq_enqueue_locked(i);
        }
    }
}

/// park(): block the current thread until unpark() is called on it. If an unpark
/// already arrived (unpark_pending), consume it and return immediately — no lost
/// wakeup. This is the primitive behind tokio's thread park/unpark.
pub fn park_self() {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        let t = task_mut(me);
        if t.unpark_pending {
            t.unpark_pending = false;
            return;
        }
        t.blk_kind = BLK_PARK;
        t.state = ST_BLOCKED;
    }
    schedule();
    // Consume the pending unpark that woke us.
    let _l = crate::sync::SCHED.lock();
    task_mut(cur()).unpark_pending = false;
}

/// unpark(tid): wake a specific parked thread, or latch a pending unpark if it is
/// not yet parked. Safe to call spuriously (multiple unpark => at most one wake).
pub fn unpark_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_BLOCKED && t.blk_kind == BLK_PARK {
        t.blk_kind = 0;
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
    } else {
        // Not parked yet: latch so a subsequent park returns immediately.
        t.unpark_pending = true;
    }
    true
}

/// One loadable segment for SYS_TASK_CREATE: destination vaddr, file bytes to
/// copy, total span (file + zero-filled bss), and the source pointer (in the
/// calling task's address space).
#[derive(Clone, Copy)]
pub struct Seg {
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub src: u64,
}

/// Create a task from an explicit list of memory segments (mechanism only — the
/// kernel does NOT know about ELF; a user-space loader builds `segs`).
/// Create a new thread in the CALLER's address space (shared CR3), seL4-style
/// (`seL4_TCB_Configure(vspace_root = parent's vspace)`). The new TCB gets its own
/// kernel stack and user stack/entry but reuses `parent`'s page tables, so memory
/// written by one thread is visible to the other — the basis for real threads
/// (tokio multi-task, one-thread-per-vCPU in easy-hypervisor). Teardown of a
/// shared-vspace thread does NOT free the page tables (the owner frees them).
pub fn thread_create(parent: usize, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    let _l = crate::sync::SCHED.lock();
    let parent_cr3 = task(parent).cr3;
    let parent_pcid = task(parent).pcid;
    if parent_cr3 == 0 { return None; }
    let tid = unsafe {
        let mut found = None;
        for i in 1..MAX_TASKS {
            if task(i).state == ST_UNUSED { found = Some(i); break; }
        }
        found?
    };
    let t = task_mut(tid);
    t.cr3 = parent_cr3;        // SHARE the address space
    t.pcid = parent_pcid;      // same PCID (same page tables)
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    t.start_arg = arg;
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = alloc_kstack().expect("kstack alloc");
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    rq_enqueue_locked(tid);
    Some(tid)
}

pub fn spawn_from_segments(parent: usize, entry: u64, stack_top: u64, segs: &[Seg]) -> Option<usize> {
    let (pml4) = crate::user::build_from_segments(segs, stack_top)?;
    let _l = crate::sync::SCHED.lock();
    let tid = unsafe {
        let mut found = None;
        for i in 1..MAX_TASKS {
            if task(i).state == ST_UNUSED {
                found = Some(i);
                break;
            }
        }
        found?
    };
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = pcid_alloc();
    t.entry = entry;
    t.user_rsp = stack_top;
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    // Kernel stack is carved from PMM (untyped-managed memory) at creation.
    let (kphys, ktop) = alloc_kstack().expect("kstack alloc");
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    rq_enqueue_locked(tid);
    Some(tid)
}

/// Spawn a ring-3 task from a static ELF image. Returns its tid.
pub fn spawn(image: &[u8]) -> Option<usize> {
    spawn_opts(image, true)
}

/// Spawn an ELF. `run == false` creates the task in a SUSPENDED, not-yet-runnable
/// state: it is fully constructed (address space, entry, caps can be granted) but
/// is NOT enqueued, so it cannot execute until `start_task` is called. This lets a
/// resource manager (init) spawn children STOPPED, wire all their capabilities
/// (including name-based session routing), and only then release them — eliminating
/// the boot race where a child runs before its capabilities are granted.
pub fn spawn_suspended(image: &[u8]) -> Option<usize> {
    spawn_opts(image, false)
}

/// Make a suspended task runnable. Idempotent if already runnable.
pub fn start_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_SUSPENDED { return false; }
    t.state = ST_RUNNABLE;
    rq_enqueue_locked(tid);
    true
}

fn spawn_opts(image: &[u8], run: bool) -> Option<usize> {
    let (pml4, entry) = user::build(image)?;
    let _l = crate::sync::SCHED.lock();
    let tid = unsafe {
        let mut found = None;
        for i in 1..MAX_TASKS {
            if task(i).state == ST_UNUSED {
                found = Some(i);
                break;
            }
        }
        // Task table full? Reap any DEAD slots inline (a spawn/wait loop never
        // returns to the idle reclaim path, so dead tasks would otherwise pile up
        // and exhaust the table).
        if found.is_none() {
            let active = paging::read_cr3();
            for i in 1..MAX_TASKS {
                let t = task_mut(i);
                if t.state == ST_DEAD && t.cr3 != 0 && t.cr3 != active {
                    if !t.shared_vspace { paging::free_user_space(t.cr3); }
                    free_kstack(t.kstack_phys);
                    t.cr3 = 0;
                    t.pcid = 0;
                    t.kstack_phys = 0;
                    t.state = ST_UNUSED;
                    t.caps = CapTable::new();
                    found = Some(i);
                    break;
                }
            }
        }
        found?
    };
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = pcid_alloc();
    t.entry = entry;
    t.user_rsp = user::USER_STACK_TOP;
    t.state = if run { ST_RUNNABLE } else { ST_SUSPENDED };
    t.blk_kind = 0;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    // Kernel stack carved from PMM (untyped-managed memory) at creation, so a
    // task consumes real memory rather than a slot in a pre-committed array.
    let (kphys, ktop) = alloc_kstack().expect("kstack alloc");
    init_task_kstack(t, kphys, ktop);
    // Every task gets a READ-only capability to the shared clock page.
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    if run {
        rq_enqueue_locked(tid);
    }
    Some(tid)
}
pub fn spawn_with_arg(image: &[u8], start_arg: u64) -> Option<usize> { let tid = spawn(image)?; task_mut(tid).start_arg = start_arg; Some(tid) }
/// Grant a capability to a task's table (used at spawn for initial caps).
pub fn give_cap(tid: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    task_mut(tid).caps.mint(kind, rights, badge)
}

/// Spawn a task that RUNS UNDER a user-minted TCB + SchedContext object: it records
/// the retyped TCB object id (tcb_obj) and adopts the retyped SC's budget/period as
/// its live MCS scheduling context — so the executing task is governed by the
/// retype-minted objects, not merely bound to them as metadata.
pub fn spawn_with_tcb(image: &[u8], tcb_id: u64, sc_id: u64) -> Option<usize> {
    let tid = spawn(image)?;
    let (budget, period) = match crate::object::sc_config(sc_id) {
        Some(v) => v,
        None => return Some(tid),
    };
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    {
        let _l = crate::sync::SCHED.lock();
        let t = task_mut(tid);
        t.tcb_obj = tcb_id;
        t.sc_budget = budget;
        t.sc_period = period;
        t.sc_remaining = budget;
        t.sc_period_end = if period == 0 { 0 } else { crate::clock::now() + period };
    }
    Some(tid)
}

/// The retyped TCB object id a task runs under (0 if not minted via a TCB).
pub fn tcb_of(tid: usize) -> u64 {
    if tid >= MAX_TASKS { return 0; }
    task(tid).tcb_obj
}

/// Set a task's scheduling priority (0 = highest). The run-queue picks the
/// highest-priority runnable task; ties are round-robin. Re-enqueueing is not
/// needed for the common case (the task is already queued); the next pop honours
/// the new priority.
pub fn set_priority(tid: usize, prio: u8) {
    if tid == 0 || tid >= MAX_TASKS {
        return;
    }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).prio = prio;
}

/// Current scheduling priority of a task (for tests/diagnostics).
pub fn priority_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS {
        return 255;
    }
    task(tid).prio
}

/// Bind an MCS-style scheduling context to a task: it may run at most `budget`
/// timer ticks per `period` ticks; the budget is replenished each period. A
/// budget of 0 means unbounded (classic task). This is a simplified seL4 MCS
/// scheduling context (budget/period with periodic replenishment).
pub fn set_scheduling_context(tid: usize, budget: u64, period: u64) {
    if tid == 0 || tid >= MAX_TASKS {
        return;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = budget;
    t.sc_period = period;
    t.sc_remaining = budget;
    t.sc_period_end = if period == 0 { 0 } else { crate::clock::now() + period };
}

/// Bind a retyped TCB object and SchedContext object to an existing scheduler
/// task: the task's MCS scheduling context is set from the SC object's
/// budget/period, and the TCB object records the task. This demonstrates that
/// TCB/SC minted via untyped retype are first-class and govern a real task.
pub fn bind_tcb_sc(tcb_id: u64, sc_id: u64, tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    let (b, p) = match crate::object::sc_config(sc_id) {
        Some(v) => v,
        None => return false,
    };
    if crate::object::tcb_config(tcb_id).is_none() {
        return false;
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    set_scheduling_context(tid, b, p);
    true
}

/// Total ticks this task has been allowed to run and still has left — for tests.
pub fn sc_remaining_of(tid: usize) -> u64 {
    if tid == 0 || tid >= MAX_TASKS {
        return 0;
    }
    task(tid).sc_remaining
}

/// Ticks this task has actually run (MCS accounting) — for tests.
pub fn ticks_run_of(tid: usize) -> u64 {
    if tid >= MAX_TASKS {
        return 0;
    }
    task(tid).ticks_run
}

/// Deterministic MCS charge/replenish for a specific task — the same logic the
/// timer's `sc_tick` applies to the running task, exposed for a unit test.
/// Returns true if the task's budget was exhausted by this charge.
pub fn sc_charge_for_test(tid: usize, now: u64) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.sc_period == 0 {
        return false;
    }
    // Replenish if the period elapsed.
    if now >= t.sc_period_end {
        let mut pe = t.sc_period_end.max(now + t.sc_period); // refill at next period
        while pe <= now {
            pe += t.sc_period;
        }
        t.sc_remaining = t.sc_budget;
        t.sc_period_end = pe;
    }
    if t.sc_remaining > 0 {
        t.sc_remaining -= 1;
    }
    t.sc_remaining == 0
}

/// MCS replenishment + budget enforcement, called every timer tick (before
/// scheduling). Returns true if the current task exhausted its budget and must
/// be preempted (the caller re-schedules).
pub fn sc_tick(now: u64) -> bool {
    // Only account/enforce once the scheduler is running user tasks. During boot
    // (AP bring-up etc.) there is no current task to charge, and locking SCHED
    // here could race the boot path.
    if !SCHED_ACTIVE.load(Ordering::Relaxed) {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    // 1. Replenish any task whose period has elapsed.
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.sc_period != 0 && t.state != ST_UNUSED && now >= t.sc_period_end {
            // refill budget and advance the period window
            t.sc_remaining = t.sc_budget;
            // advance period_end past `now` in whole periods
            let mut pe = t.sc_period_end;
            while pe <= now {
                pe += t.sc_period;
            }
            t.sc_period_end = pe;
        }
    }
    // 2. Charge the running task one tick; if it exhausts budget, preempt it.
    let c = cur();
    if c != 0 {
        let t = task_mut(c);
        t.ticks_run += 1;
        if t.sc_period != 0 {
            if t.sc_remaining > 0 {
                t.sc_remaining -= 1;
            }
            if t.sc_remaining == 0 {
                return true; // budget exhausted -> caller should preempt
            }
        }
    }
    false
}

/// Mint a Device capability for virtio-mmio `slot` into `tid`.
pub fn give_device_cap(tid: usize, slot: u64) -> Option<usize> {
    give_device_cap_rights(tid, slot, Rights::READ | Rights::WRITE)
}

/// Like `give_device_cap` but with explicit rights (e.g. include GRANT so an init
/// can re-distribute the device to a driver).
pub fn give_device_cap_rights(tid: usize, slot: u64, rights: Rights) -> Option<usize> {
    let (base, len) = crate::platform::slot_window(slot)?;
    let id = crate::object::create_full(crate::object::ObjType::Device, base, len)?;
    task_mut(tid).caps.mint(ObjKind::Device(id), rights, 0)
}

/// Map a SharedRegion into `tid`'s space at a deterministic high VA; returns VA.
pub fn map_region_into(tid: usize, id: u64) -> Option<u64> {
    map_region_with_rights(tid, id, Rights::READ | Rights::WRITE)
}

/// Map a shared region; writable only if `rights` grants WRITE.
pub fn map_region_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let (base, len) = crate::object::region_info(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Stride MUST be >= the largest possible region size, else a later region's mapping overlaps
    // an earlier one's VA range and clobbers its PTEs. The guest-RAM region is 256 MiB, so a 16 MiB
    // stride made the disk-region map land inside RAM's span -> the VMM's own region_va access to
    // high guest RAM (>=16 MiB, e.g. a FreeBSD virtio header/descriptor at GPA ~37 MiB) read a
    // corrupted/aliased page (zeroed), so virtio headers looked empty and BSD root-mount stalled.
    // 256 MiB covers the largest region (RAM); smaller regions (disk 64 MiB, fb ~8 MiB) fit.
    // VA slot comes from the region's UNIQUE monotonic va_slot, NOT from the
    // object-table index (id & 0xffff): the index is reused on destroy, which used
    // to hand a fresh region the same VA as a dead one whose PTEs lingered in some
    // task -> aliasing / spurious #PF. va_slot is never reused, so every region has
    // a distinct VA for the life of the system. 256 MiB stride fits the largest
    // region (guest RAM); the user VA space (~128 TiB) has ample room.
    let va_slot = crate::object::region_va_slot(id)? as u64;
    let va = crate::arch::region_va_base() + va_slot * 0x1000_0000; // 256 MiB stride per region

    let pages = (len as usize + crate::arch::page_size() as usize - 1) / crate::arch::page_size() as usize;
    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
    if rights.contains(Rights::WRITE) {
        flags |= crate::arch::map::WRITE;
    }
    if crate::object::region_is_scatter(id) {
        // Scatter region: each page maps to its own recorded host frame.
        for p in 0..pages {
            let f = crate::object::region_frame(id, p).unwrap_or(0);
            if f == 0 { return None; }
            crate::arch::map_page(cr3, va + (p as u64) * crate::arch::page_size(), f, flags);
        }
    } else {
        for p in 0..pages {
            crate::arch::map_page(
                cr3,
                va + (p as u64) * crate::arch::page_size(),
                base + (p as u64) * crate::arch::page_size(),
                flags,
            );
        }
    }
    Some(va)
}

/// Physical base address of a SharedRegion capability (for DMA).
pub fn region_phys(id: u64) -> Option<u64> {
    crate::object::region_info(id).map(|(b, _)| b)
}

/// Map the shared-page object `id` into task `tid`'s address space (read-write,
/// user-accessible) and return the user virtual address. Requires `tid` to hold a
/// capability referencing `id` (checked by the caller/syscall).
pub fn map_shared_into(tid: usize, id: u64) -> Option<u64> {
    map_shared_with_rights(tid, id, Rights::READ | Rights::WRITE)
}

/// Map a Frame object (a 4 KiB page carved from untyped) into `tid` at a
/// deterministic VA; returns the VA. Writable + user.
pub fn map_frame_into(tid: usize, id: u64) -> Option<u64> {
    let phys = crate::object::frame_info(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    let slot = (id % 256) as u64;
    let va = crate::arch::shared_va_base() + 0x80 * crate::arch::shared_va_stride()
        + slot * crate::arch::shared_va_stride();
    crate::arch::map_page(
        cr3,
        va,
        phys,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER,
    );
    Some(va)
}

/// Map a shared page with the given rights (W only if `rights` contains WRITE).
/// The caller must have verified the cap grants at least READ.
pub fn map_shared_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let frame = crate::object::shared_frame(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Deterministic per-object slot so re-mapping yields the same VA.
    let slot = (id % 256) as u64;
    let va = crate::arch::shared_va_base() + slot * crate::arch::shared_va_stride();
    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
    if rights.contains(Rights::WRITE) {
        flags |= crate::arch::map::WRITE;
    }
    crate::arch::map_page(cr3, va, frame, flags);
    Some(va)
}

/// Does `tid` hold any capability referencing object `id` with at least READ?
pub fn holds_obj_cap(tid: usize, id: u64) -> bool {
    let t = task(tid);
    for slot in 0..t.caps.capacity() {
        if let Some(c) = t.caps.get(slot) {
            if c.kind.references(id) {
                return true;
            }
        }
    }
    false
}

/// Unmap `frame` from every task's address space. Returns total mappings cleared.
/// Called by object::destroy BEFORE the frame is freed, so no task is left
/// holding a dangling mapping to memory about to be returned to the PMM.
pub fn unmap_frame_everywhere(frame: u64) -> usize {
    let mut n = 0;
    for i in 0..MAX_TASKS {
        let cr3 = task(i).cr3;
        if cr3 != 0 {
            n += crate::paging::unmap_frame(cr3, frame);
        }
    }
    // The active address space may be the boot/idle one (task 0 with cr3 0).
    let boot = crate::paging::read_cr3();
    if task(0).cr3 == 0 {
        n += crate::paging::unmap_frame(boot, frame);
    }
    n
}

pub fn task_state(tid: usize) -> u8 {
    task(tid).state
}

pub fn task_exit_code(tid: usize) -> i64 {
    task(tid).exit_code
}

/// Reserve a task slot for topology demos: no address space, never scheduled.
/// Its capability table is fully usable by the declarative topology reconciler.
pub fn spawn_user_stub() -> Option<usize> {
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        if t.state == ST_UNUSED {
            t.state = ST_DEAD; // occupied, never runnable; cr3=0 so reclaim skips
            t.cr3 = 0;
            return Some(i);
        }
    }
    None
}

/// Release a stub task created by `spawn_user_stub` (back to UNUSED).
pub fn free_stub(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS {
        return;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.cr3 == 0 && t.state == ST_DEAD {
        free_kstack(t.kstack_phys);
        t.kstack_phys = 0;
        t.state = ST_UNUSED;
        t.caps = crate::cap::CapTable::new();
    }
}

pub fn cap_count(tid: usize) -> usize {
    let mut n = 0;
    for slot in 0..task(tid).caps.capacity() {
        if task(tid).caps.get(slot).is_some() {
            n += 1;
        }
    }
    n
}

/// Find a cap slot in `tid` matching an endpoint kind + rights.
pub fn find_endpoint_cap(tid: usize, idx: u64, need: Rights) -> Option<usize> {
    for slot in 0..task(tid).caps.capacity() {
        if let Some(c) = task(tid).caps.get(slot) {
            if c.kind == ObjKind::Endpoint(idx) && c.rights.contains(need) {
                return Some(slot);
            }
        }
    }
    None
}

/// Find the READ-only clock-page capability in `tid`.
pub fn find_clock_cap(tid: usize) -> Option<usize> {
    for slot in 0..task(tid).caps.capacity() {
        if let Some(c) = task(tid).caps.get(slot) {
            if c.kind == ObjKind::ClockPage && c.rights.contains(Rights::READ) {
                return Some(slot);
            }
        }
    }
    None
}

// ---- Scheduler entry: boot context acts as the idle task (task 0). ----
static mut BOOT_CR3: u64 = 0;

pub fn run() {
    // Capture the boot context as idle task 0.
    let boot_cr3 = paging::read_cr3();
    unsafe { BOOT_CR3 = boot_cr3 };
    // Reset all endpoint rendezvous state: a previous round may have left a
    // stale queued message/sender/receiver, which would corrupt this round.
    unsafe {
        for e in EPS.iter_mut() {
            *e = EMPTY_EP;
        }
        // Reset all per-core ready queues for a fresh round, then re-enqueue any
        // task that is already RUNNABLE (tasks are spawned fresh each round, so
        // this is normally empty, but it keeps run() self-consistent).
        {
            let _l = crate::sync::SCHED.lock();
            for c in 0..MAX_CORES { RQ_LEN[c].0 = 0; RQ_ATOMIC[c].0.store(0, Ordering::Release); }
            for i in 1..MAX_TASKS {
                if task(i).state == ST_RUNNABLE { rq_enqueue_locked(i); }
            }
        }
    }
    let boot_rsp: u64;
    unsafe { asm!("mov {}, rsp", out(reg) boot_rsp, options(nostack, preserves_flags)) };
    let me = crate::smp::this_cpu();
    unsafe {
        task_mut(0).state = ST_RUNNABLE;
        task_mut(0).cr3 = boot_cr3;
        task_mut(0).kstack_top = boot_rsp;
        task_mut(0).fpu_disabled = true; // idle never uses FPU -> skip FXSAVE/FXRSTOR
        CUR_BY_CORE[me & (MAX_CORES - 1)].0 = 0;
        IDLE_CR3[me & (MAX_CORES - 1)] = boot_cr3;
        CURRENT = 0;
    }
    SCHED_ACTIVE.store(true, Ordering::Relaxed);
    let mut no_progress_spins: u64 = 0;

    loop {
        crate::cpu::enable_interrupts(); // switch leaves IF=0; re-enable each iteration
        if all_user_tasks_done() {
            SCHED_ACTIVE.store(false, Ordering::Relaxed);
            reclaim_dead();
            // Restore the boot address space: while running user tasks the CPU's
            // CR3 was one of theirs; put the kernel back on its own tables.
            unsafe {
                if BOOT_CR3 != 0 {
                    paging::load_cr3(BOOT_CR3);
                }
            }
            return;
        }
        // Stall analysis: when nothing is runnable, decide between (a) round
        // complete — only recv-blocked servers remain and no sender exists, so no
        // further request will ever come; (b) real deadlock — a sender is blocked
        // with no matching receiver, or a notify/wait whose source is gone.
        if !any_runnable() {
            let mut has_sender = false;   // kind 1: blocked trying to send
            let mut has_recv = false;     // kind 2: blocked receiving
            let mut has_other = false;    // sleep/notify/wait (timer/child driven)
            for i in 1..MAX_TASKS {
                let t = task(i);
                if t.state != ST_BLOCKED { continue; }
                match t.blk_kind {
                    1 => has_sender = true,
                    2 => has_recv = true,
                    _ => has_other = true,
                }
            }
            // A task may be briefly blocked on a reply a peer is about to send, so
            // give a short grace before concluding anything.
            let quiescent = !has_sender && !has_other;
            no_progress_spins += 1;
            if no_progress_spins < 500_000 {
                for _ in 0..64 { unsafe { core::arch::asm!("pause", options(nomem, nostack)) } }
                continue;
            }
            // Persistent system: idle services waiting for IRQs/notifications or a
            // timer wake are NOT a deadlock — they are a live, idle desktop. Idle
            // the core until the next interrupt (device IRQ, timer tick) so they can
            // run again, and never tear them down. A genuine stalled sender (kind 1,
            // no matching receiver ever) is still a deadlock and is reported.
            if is_persistent() && !has_sender {
                no_progress_spins = 0;
                unsafe { asm!("sti; hlt", options(nomem, nostack)) };
                continue;
            }
            if quiescent {
                // Only idle recv-blocked servers remain → the round is complete.
                SCHED_ACTIVE.store(false, Ordering::Relaxed);
                for i in 1..MAX_TASKS {
                    let t = task_mut(i);
                    if t.state == ST_BLOCKED { t.state = ST_DEAD; }
                }
                reclaim_dead();
                unsafe { if BOOT_CR3 != 0 { paging::load_cr3(BOOT_CR3); } }
                return;
            }
            // A blocked sender with no receiver, or a sleeper/notifier that never
            // wakes: a genuine stall. Abort the round with a diagnostic.
            serial::write_str("[mk]   DEADLOCK: stalled IPC: ");
            for i in 1..MAX_TASKS {
                let t = task(i);
                if t.state == ST_BLOCKED {
                    serial::write_str("t");
                    serial::write_u32(i as u32);
                    serial::write_str("(");
                    serial::write_u32(t.blk_kind as u32);
                    serial::write_str(",ep");
                    serial::write_u32(t.blk_ep as u32);
                    serial::write_str(") ");
                }
            }
            serial::write_str("\n");
            for i in 1..MAX_TASKS {
                let t = task_mut(i);
                if t.state == ST_BLOCKED { t.state = ST_DEAD; }
            }
            continue;
        }
        no_progress_spins = 0; // there was runnable work → progress
        // Lock-free idle backoff for THIS core. If nothing is queued for the BSP
        // itself, do NOT call schedule()/reclaim_dead() (each takes the global
        // SCHED lock): the real work may be pinned to an AP, and a BSP that spins
        // on the shared lock every iteration makes the AP's every IPC contend on
        // the same cache line — self-inflicted big-lock serialization (this made a
        // LONE AP pair swing up to 6x). Read the per-core atomic instead and back
        // off, exactly like the AP idle loop. `all_user_tasks_done()` above is a
        // lock-free scan, so round completion is still detected each iteration.
        if RQ_ATOMIC[0].0.load(Ordering::Acquire) == 0 {
            for _ in 0..512 { unsafe { core::arch::asm!("pause", options(nomem, nostack)) } }
            continue;
        }
        // If every runnable task is MCS budget-blocked, calling schedule() would just
        // bounce to idle and spin. Instead wait one timer tick so sc_tick replenishes
        // a budget (hlt returns on the next interrupt), then retry.
        if !any_pickable() {
            unsafe { asm!("sti; hlt", options(nomem, nostack)) };
            continue;
        }
        schedule();
        // After switching away from a finished task, reclaim its address space
        // from this (idle) context where its CR3 is not active.
        reclaim_dead();
    }
}

fn any_runnable() -> bool {
    for i in 1..MAX_TASKS {
        if task(i).state == ST_RUNNABLE { return true; }
    }
    false
}

/// Is any RUNNABLE task currently pickable (not MCS budget-blocked)? When false but
/// `any_runnable()` is true, every runnable task is waiting for budget replenishment.
fn any_pickable() -> bool {
    for i in 1..MAX_TASKS {
        let t = task(i);
        if t.state != ST_RUNNABLE { continue; }
        let blocked = t.sc_period != 0 && t.sc_remaining == 0;
        if !blocked { return true; }
    }
    false
}

fn all_user_tasks_done() -> bool {
    for i in 1..MAX_TASKS {
        let s = task(i).state;
        if s == ST_RUNNABLE || s == ST_BLOCKED {
            return false;
        }
    }
    true
}

/// Run the scheduler on an AP. Sets up this core's per-CPU state (current = its
/// idle context) and schedules any runnable task pinned to `core`. Returns when
/// nothing is runnable for this core (caller then idles/ticks). Safe to call
/// repeatedly.
/// Per-core slot: the exclusive user-task id the BSP has handed to that AP (or
/// usize::MAX if none). APs take from here instead of scanning the shared TASKS.
static AP_TASK: [core::sync::atomic::AtomicUsize; MAX_CORES] = [
    core::sync::atomic::AtomicUsize::new(usize::MAX), core::sync::atomic::AtomicUsize::new(usize::MAX),
    core::sync::atomic::AtomicUsize::new(usize::MAX), core::sync::atomic::AtomicUsize::new(usize::MAX),
    core::sync::atomic::AtomicUsize::new(usize::MAX), core::sync::atomic::AtomicUsize::new(usize::MAX),
    core::sync::atomic::AtomicUsize::new(usize::MAX), core::sync::atomic::AtomicUsize::new(usize::MAX),
];

/// BSP hands `tid` to `core` to run exclusively.
pub fn assign_task_to_core(core: usize, tid: usize) {
    task_mut(tid).pref_cpu = core as u8;
    AP_TASK[core & (MAX_CORES - 1)].store(tid, Ordering::SeqCst);
}

/// A single global handoff slot so exactly ONE AP runs the demo task (avoids two
/// cores racing on the same tid). `usize::MAX` = empty.
static AP_BOOT_TASK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);

/// BSP offers a task to whichever AP reaches the boot handoff first.
pub fn offer_boot_task(tid: usize) {
    // pin away from BSP so the BSP scheduler never picks it up
    task_mut(tid).pref_cpu = 1;
    AP_BOOT_TASK.store(tid, Ordering::SeqCst);
}

/// AP tries to take the boot task (exactly one succeeds).
pub fn ap_take_task(_core: usize) -> Option<usize> {
    let t = AP_BOOT_TASK.swap(usize::MAX, Ordering::SeqCst);
    if t == usize::MAX { None } else { Some(t) }
}

/// Run a single user task on this core (exclusive handoff) using the normal
/// switch_context path, so SYS_EXIT returns cleanly to this core's idle context.
pub fn task_run_info(tid: usize) -> (u64,u64,u64,u64) { let n = task(tid); (n.cr3, n.entry, n.user_rsp, n.kstack_top) }
pub unsafe fn ap_prepare(core: usize, tid: usize, kstack_top: u64) {
    CUR_BY_CORE[core & (MAX_CORES - 1)].0 = tid;
    gdt::set_rsp0_for(core, kstack_top);
    AP_LAST_TID.store(tid as u64, Ordering::SeqCst);
}
pub unsafe fn ap_enter(cr3: u64, pcid: u16, entry: u64, user_rsp: u64, start_arg: u64) -> ! { paging::load_cr3_pcid(cr3, pcid); user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
pub fn run_task_on_core(core: usize, tid: usize) {
    AP_READY[core & (MAX_CORES - 1)].0.store(true, Ordering::Relaxed);
    let (cr3, pcid, entry, user_rsp, kstack_top, start_arg) = { let n = task(tid); (n.cr3, n.pcid, n.entry, n.user_rsp, n.kstack_top, n.start_arg) };
    unsafe {
        CUR_BY_CORE[core & (MAX_CORES - 1)].0 = tid;
        gdt::set_rsp0_for(core, kstack_top);
        paging::load_cr3_pcid(cr3, pcid);
    }
    AP_LAST_TID.store(tid as u64, Ordering::SeqCst);
    unsafe { user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
}

pub fn ap_sched_init(core: usize) {
    let idle_cr3 = paging::read_cr3();
    unsafe {
        CUR_BY_CORE[core & (MAX_CORES - 1)].0 = 0;
        IDLE_CR3[core & (MAX_CORES - 1)] = idle_cr3;
        IDLE_KCTX[core & (MAX_CORES - 1)] = 0;
    }
    AP_READY[core & (MAX_CORES - 1)].0.store(true, Ordering::Relaxed);
}

/// Per-CPU scheduler loop for an AP. Pops tasks from this core's run-queue
/// (`RQ[core]`) via `schedule()`; when a task exits/blocks, `switch_context`
/// returns to this core's idle context and the loop runs the next queued task.
/// An AP is a permanent worker (never retired after one task) and preempts its
/// own user tasks via the LAPIC timer. Task state is guarded by `sync::SCHED`.
pub fn ap_scheduler_loop(core: usize) -> ! {
    let core = core & (MAX_CORES - 1);
    ap_sched_init(core);
    crate::smp::AP_STAGE[core].0.store(10, Ordering::SeqCst);
    // Don't touch shared TASKS until the BSP has finished bring_up.
    while !crate::smp::AP_GO.load(Ordering::SeqCst) {
        for _ in 0..1024 { unsafe { core::arch::asm!("pause", options(nomem, nostack)) } }
    }
    crate::smp::AP_STAGE[core].0.store(11, Ordering::SeqCst);
    // Enable this AP's LAPIC timer (vector 0x20, same as the BSP's PIT IRQ0) and
    // unmask interrupts so the AP preempts its own user tasks symmetrically. The
    // timer only matters while a user task runs (preempt() gates on from_user and
    // SCHED_ACTIVE); between tasks the idle loop just burns its pause backoff.
    crate::smp::enable_lapic_timer(0x20);
    crate::cpu::enable_interrupts();
    loop {
        crate::cpu::enable_interrupts(); // switch leaves IF=0; re-enable each iteration
        // Lock-free check: is there queued work for this core? Reading the per-core
        // atomic avoids taking the global SCHED lock every idle poll (a big source
        // of cross-core cache-line bouncing under load). We only take the lock when
        // there is actually work to pick.
        if RQ_ATOMIC[core].0.load(Ordering::Acquire) == 0 {
            for _ in 0..8192 { unsafe { core::arch::asm!("pause", options(nomem, nostack)) } }
            continue;
        }
        let has_work = {
            let _l = crate::sync::SCHED.lock();
            unsafe { rq_has_runnable_locked(core) }
        };
        if has_work {
            crate::smp::AP_STAGE[core].0.store(12, Ordering::SeqCst);
            // Run until the task exits/blocks; switch_context returns us to this
            // core's idle context (the loop here) when nothing else is runnable.
            schedule();
            crate::smp::AP_STAGE[core].0.store(11, Ordering::SeqCst);
        } else {
            // No work queued for this core right now: idle, then re-check. An AP
            // is a permanent worker — never retired after one task.
            for _ in 0..8192 { unsafe { core::arch::asm!("pause", options(nomem, nostack)) } }
        }
    }
}

pub fn run_ap(core: usize) {
    ap_sched_init(core);
    loop {
        crate::cpu::enable_interrupts(); // switch leaves IF=0; re-enable each iteration
        // Exit this round when no runnable task is pinned to this core.
        let mut any = false;
        for i in 1..MAX_TASKS {
            if task(i).state == ST_RUNNABLE && task(i).pref_cpu as usize == core {
                any = true;
                break;
            }
        }
        if !any {
            return;
        }
        schedule();
    }
}

/// Revoke every capability referencing `id` across all task tables. Returns the
/// total number revoked. Called by `object::destroy`.
pub fn revoke_object_everywhere(id: u64) -> usize {
    let mut n = 0;
    for i in 0..MAX_TASKS {
        n += task_mut(i).caps.revoke_object(id);
    }
    n
}

/// True once no task is left in the transient DEAD state (all reclaimed).
pub fn all_tasks_reclaimed() -> bool {
    for i in 1..MAX_TASKS {
        if task(i).state == ST_DEAD {
            return false;
        }
    }
    true
}
