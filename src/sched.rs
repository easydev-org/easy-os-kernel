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

#[inline]
unsafe fn arch_spin_hint() {
    #[cfg(target_arch = "x86_64")] core::arch::asm!("pause", options(nomem, nostack));
    #[cfg(target_arch = "aarch64")] core::arch::asm!("yield", options(nomem, nostack));
}


#[inline]
unsafe fn arch_idle() {
    #[cfg(target_arch = "x86_64")] core::arch::asm!("hlt", options(nomem, nostack));
    #[cfg(target_arch = "aarch64")] core::arch::asm!("wfe", options(nomem, nostack));
}
#[inline]
unsafe fn arch_idle_irq() {
    #[cfg(target_arch = "x86_64")] core::arch::asm!("sti; hlt", options(nomem, nostack));
    #[cfg(target_arch = "aarch64")] { core::arch::asm!("msr daifclr, #0xf", "wfe", options(nomem, nostack)); }
}


pub const MAX_TASKS: usize = 64;
pub const KSTACK: usize = 32768;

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
pub const ST_UNIX_SYSCALL: u8 = 6; // parked awaiting supervisor syscall translation

/// Per-task FPU/vector state area. Large enough for XSAVE with x87|SSE|AVX
/// (832 bytes) and 64-byte aligned as XSAVE requires.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FpuArea(pub [u8; 1024]);

impl FpuArea {
    /// Default architectural FPU/vector state for a fresh task (issue #15).
    ///
    /// A zeroed XSAVE area restores MXCSR=0 (all SSE exceptions unmasked,
    /// default handler) and x87 FCW=0, so the first SSE instruction that
    /// raises a masked-by-default exception (denormal/inexact/underflow)
    /// delivers #XM (vector 19). Linux initialises every new task with
    /// FCW=0x037f (all x87 exceptions masked), FTW=0xffff (all regs empty),
    /// MXCSR=0x1f80 (all SSE exception masks set, round-to-nearest), and the
    /// XSAVE header's XSTATE_BV = x87|SSE|AVX (0x7) so XRSTOR loads this
    /// state instead of treating the area as uninitialised.
    pub const fn init_state() -> Self {
        let mut b = [0u8; 1024];
        #[cfg(not(target_arch = "x86_64"))]
        { return FpuArea(b); } // FP/SIMD regs: all zero, FPSR/FPCR/fcsr = 0
        // Legacy FXSAVE region (bytes 0..512):
        b[0] = 0x7f; b[1] = 0x03; // FCW = 0x037f
        b[4] = 0xff; b[5] = 0xff; // FTW (abridged) = all empty
        b[24] = 0x80; b[25] = 0x1f; // MXCSR = 0x1f80
        // XSAVE header (bytes 512..576): XSTATE_BV = x87|SSE|AVX.
        b[512] = 0x07;
        FpuArea(b)
    }
}

#[repr(C, align(64))]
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
    /// One-shot REPLY CAPABILITY (seL4 `tcbReply`): set when the last received
    /// message came from a Call. It is the server's authority to reply to exactly
    /// that caller (single use); SYS_REPLY/ReplyRecv consume it and deliver
    /// straight to the caller's TCB. -1 = no pending reply cap. The caller is
    /// blocked in BLK_REPLY and is NOT on any endpoint wait queue.
    pub pending_reply_to: i16,
    pub pending_reply_ep: u64,
    /// Sequence number of the Call whose reply binding this is (matches the
    /// caller's `call_seq`), so a saved Reply object cannot deliver into a
    /// later, unrelated Call from the same caller.
    pub pending_reply_seq: u64,
    /// Monotonic per-task Call sequence (incremented on every Call).
    pub call_seq: u64,
    /// For a caller blocked in BLK_REPLY: the tid of the server that currently
    /// holds our reply capability (-1 while the request is still queued on the
    /// send endpoint and not yet received). Lets timeout/kill cancel the reply cap
    /// on the server side without scanning tasks or endpoint queues.
    pub call_server: i16,
    pub parent: i16,   // parent tid (-1 for root/kernel-spawned)
    /// True when this thread SHARES another TCB's VSpace (CR3). A thread created
    /// via SYS_THREAD_CREATE does not own its page tables, so teardown must NOT
    /// free_cr3 (the owner's exit does). Mirrors seL4's TCB VSpace sharing.
    pub shared_vspace: bool,
    /// Shared-trap-frame delegation handler (seL4-style OS-server protocol):
    /// if `handler_tid >= 0`, a delegated syscall/fault in this task is parked
    /// and that handler's Notification (`handler_notif`, a slot in the handler's
    /// cap table) is signalled. Used only when a trap frame is bound
    /// (`trap_frame != 0`); plain faults without a trap frame use the seL4
    /// fault endpoint (`fault_ep`). -1 = no handler.
    pub handler_tid: i16,
    pub handler_notif: i16, // slot in the handler's cap table of the Notification
    /// Delegated-syscall guest: when true, the task's syscalls are not dispatched
    /// as easyos syscalls. The kernel writes the full arch TrapFrame into the
    /// shared trap-frame page (`trap_frame`, a Frame bound with TCB.SetTrapFrame),
    /// parks the task, and signals the handler notification (`handler_tid`/
    /// `handler_notif`). The handler edits the shared frame and resumes via TCB
    /// resume.
    pub delegate_syscalls: bool,
    /// Physical address of the shared trap-frame page (0 = none bound).
    pub trap_frame: u64,
    /// User TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp), loaded on switch.
    pub tls_base: u64,
    /// Last VSpace TLB generation this task saw at switch-in. If the VSpace was
    /// mutated while the task was not running, the switch forces a TLB flush.
    pub tlb_seen: u32,
    pub fault_addr: u64, // CR2 of the last fault (valid while BLK_FAULTED)
    pub fault_rip: u64,  // instruction pointer at the fault
    pub fault_err: u64,  // error code / vector
    /// Fault endpoint object id (0 = none): a fault is delivered as an IPC Call
    /// to a receiver waiting on this endpoint (seL4 fault endpoint).
    pub fault_ep: u64,
    /// Timeout endpoint object id (0 = none): a Call timeout on this task is
    /// delivered as a Timeout fault (seL4 MCS timeout endpoint) instead of
    /// returning CALL_STATUS_TIMEOUT directly.
    pub timeout_ep: u64,
    /// True while the task is parked in a fault-endpoint delivery (waiting for
    /// the handler's Reply or a TCB.Resume).
    pub faulting: bool,
    pub exit_code: i64,
    pub waking_at: u64, // tick to wake from sleep (0 = not sleeping)
    /// park()/unpark(): a pending unpark that arrived before/independently of a
    /// park is latched here so the next park returns immediately (no lost wakeup).
    pub unpark_pending: bool,
    pub pref_cpu: u8,  // core this task is pinned to (SMP)
    pub prio: u8,      // scheduling priority (0 = highest); same-prio is round-robin
    /// seL4 MCP (maximum controlled priority): the highest priority (smallest
    /// number) this task may assign to other tasks via the TCB priority setters.
    /// Default 0 (highest / unrestricted, like the root task); a task can lower
    /// its own MCP with TCB_SetMCPriority to restrict its delegates.
    pub mcp: u8,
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
    /// SchedContext *object* bound to this task (0 = none). When non-zero, the
    /// SC's refill list (multiple (budget, period) pairs) drives replenishment,
    /// and sc_refill_idx is the current refill entry (seL4 MCS refill list).
    pub sc_obj: u64,
    pub sc_refill_idx: u8,
    /// seL4 MCS scheduling-context donation: when a passive server (no SC of its
    /// own) receives a Call, the caller's SC is moved to the server for the
    /// duration of the Call and this records the donor tid (-1 = none). Reply
    /// moves the (partly consumed) SC back to the caller.
    pub sc_donated_from: i16,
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
    /// Absolute tick at which a BLK_REPLY caller gives up waiting (0 = no deadline).
    /// Set from a Call's timeout hint; checked in `wake_sleepers` (the timer path).
    pub call_deadline: u64,
    /// Endpoint object-table index this task is currently queued on as a sender
    /// / receiver, or NO_EP (-1) when not queued. A task can sit on at most one
    /// sender queue and at most one receiver queue (a BLK_REPLY caller whose
    /// request is not yet received sits on the send endpoint's sender queue; a
    /// plain SEND/RECV blocks on one queue). `dequeue_from_eps` uses these to
    /// remove a dying task in O(1) (issue #21). Endpoints are object-table
    /// entries (not a fixed EPS array) so the number of endpoints is bounded only
    /// by memory, like seL4 endpoints retyped from untyped.
    pub queued_send_ep: i32,
    pub queued_recv_ep: i32,
    /// Intrusive endpoint wait-queue links (seL4 tcbEPPrev/tcbEPNext): a task
    /// is on at most one endpoint queue at a time, so one prev/next pair suffices.
    /// Encoded as tid+1 (0 = none) so a zero-initialised TCB is "not queued".
    pub ep_prev: u16,
    pub ep_next: u16,
    /// Which queue the task is on: 0 none, 1 sender queue, 2 receiver queue.
    pub ep_side: u8,
    pub fpu: FpuArea, // FXSAVE area (x87/SSE state), 16-byte aligned
}
/// No endpoint queue: the task is not on any endpoint wait queue.
pub const NO_EP: i32 = -1;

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
            pending_reply_seq: 0,
            call_seq: 0,
            call_server: -1,
            parent: -1,
            handler_tid: -1,
            handler_notif: -1,
            delegate_syscalls: false,
            trap_frame: 0,
            tls_base: 0,
            tlb_seen: 0,
            fault_addr: 0,
            fault_rip: 0,
            fault_err: 0,
            fault_ep: 0,
            timeout_ep: 0,
            faulting: false,
            exit_code: 0,
            waking_at: 0,
            unpark_pending: false,
            pref_cpu: 0,
            prio: 128,
            mcp: 0,
            sc_budget: 0,
            sc_period: 0,
            sc_remaining: 0,
            sc_period_end: 0,
            sc_obj: 0,
            sc_refill_idx: 0,
            sc_donated_from: -1,
            ticks_run: 0,
            tcb_obj: 0,
            call_status: CALL_STATUS_OK,
            call_deadline: 0,
            queued_send_ep: NO_EP,
            queued_recv_ep: NO_EP,
            ep_prev: 0,
            ep_next: 0,
            ep_side: 0,
            fpu: FpuArea::init_state(),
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
pub fn alloc_pcid() -> u16 { pcid_alloc() }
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
pub const MAX_CORES: usize = 8;
/// Cache-line-padded cell: prevents false sharing when each core writes its own
/// slice of a per-core array. Two adjacent cores' `CUR_BY_CORE[i]` live in the
/// same 64-byte line without this, so every context switch on core A invalidates
/// core B's copy — the core source of multi-core slowdown we measured.
#[repr(C, align(64))]
pub struct Pad64<T>(pub T);
static mut CUR_BY_CORE: [Pad64<usize>; MAX_CORES] = [const { Pad64(0) }; MAX_CORES];
static mut IDLE_KCTX: [u64; MAX_CORES] = [0; MAX_CORES];
static mut IDLE_FPU: [FpuArea; MAX_CORES] = [const { FpuArea::init_state() }; MAX_CORES];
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

pub fn is_active() -> bool { SCHED_ACTIVE.load(Ordering::Relaxed) }
pub fn activate() { SCHED_ACTIVE.store(true, Ordering::Relaxed); }

/// True when the arch uses XSAVE/XRSTOR for task switches (x86 with AVX).
#[inline]
fn xsave_on() -> bool {
    #[cfg(target_arch = "x86_64")]
    { crate::cpu::XSAVE_ENABLED.load(Ordering::Relaxed) }
    #[cfg(not(target_arch = "x86_64"))]
    { false }
}

#[cfg(target_arch = "x86_64")]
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
    /* Save FPU/vector state: XSAVE (YMM included) when enabled (meta bit2),
       else legacy FXSAVE. Skip when prev task has FPU disabled (meta bit0). */
    test qword ptr [r8 + 32], 4
    jz 2f
    test qword ptr [r8 + 32], 1
    jnz 8f
    mov r10, rdx
    mov eax, -1
    mov edx, -1
    xsave [r10]
    jmp 8f
2:
    test qword ptr [r8 + 32], 1
    jnz 8f
    fxsave [rdx]
8:
    mov [rdi], rsp
    mov rax, [r8]               /* cr3 value */
    test rax, rax
    jz 1f
    mov cr3, rax
1:
    mov rsp, rsi
    /* Restore FPU/vector state: XRSTOR when enabled (meta bit2), else FXRSTOR.
       Skip when next task has FPU disabled (meta bit1). */
    test qword ptr [r8 + 32], 4
    jz 3f
    test qword ptr [r8 + 32], 2
    jnz 9f
    mov r10, rcx
    mov eax, -1
    mov edx, -1
    xrstor [r10]
    jmp 9f
3:
    test qword ptr [r8 + 32], 2
    jnz 9f
    fxrstor [rcx]
9:
    /* Load the incoming task's TLS base (FS_BASE) when nonzero. */
    mov rax, [r8 + 40]
    test rax, rax
    jz 7f
    mov rdx, rax
    shr rdx, 32
    mov rcx, 0xC0000100
    wrmsr
7:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
"#
);


#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .text
    // fn switch_context(old_sp, new_sp, old_fpu, new_fpu, *meta)
    //   x0=old_sp  x1=new_sp  x2=old_fpu  x3=new_fpu  x4=*meta
    // Saves callee-saved x19..x30 + sp into *old_sp, the 32 q-registers
    // (v0..v31) + FPSR + FPCR into *old_fpu, installs new_sp, restores the
    // incoming task's FP/SIMD state from *new_fpu. CPACR_EL1.FPEN=0b11 is set
    // at boot so these EL1 accesses are legal.
    .global switch_context
switch_context:
    sub sp, sp, #(13*8)
    stp x19, x20, [sp, #16*0]
    stp x21, x22, [sp, #16*1]
    stp x23, x24, [sp, #16*2]
    stp x25, x26, [sp, #16*3]
    stp x27, x28, [sp, #16*4]
    stp x29, x30, [sp, #16*5]
    mov x9, sp
    str x9, [x0]          // *old_sp = current sp
    // Save outgoing FP/SIMD: 32 x 128-bit q regs (512 bytes) + FPSR/FPCR.
    stp q0,  q1,  [x2, #0]
    stp q2,  q3,  [x2, #32]
    stp q4,  q5,  [x2, #64]
    stp q6,  q7,  [x2, #96]
    stp q8,  q9,  [x2, #128]
    stp q10, q11, [x2, #160]
    stp q12, q13, [x2, #192]
    stp q14, q15, [x2, #224]
    stp q16, q17, [x2, #256]
    stp q18, q19, [x2, #288]
    stp q20, q21, [x2, #320]
    stp q22, q23, [x2, #352]
    stp q24, q25, [x2, #384]
    stp q26, q27, [x2, #416]
    stp q28, q29, [x2, #448]
    stp q30, q31, [x2, #480]
    mrs x10, fpsr
    mrs x11, fpcr
    str x10, [x2, #512]
    str x11, [x2, #520]
    mov sp, x1            // switch to new task's stack
    // Load the incoming task's address space from SwitchMeta[0] (cr3/TTBR0), if set.
    // This makes each task run in its own page tables after a switch (EL0 context
    // switch): without it, a task resumed after another would use the wrong TTBR0.
    ldr x9, [x4, #0]      // meta.cr3 (0 = skip)
    cbz x9, 1f
    msr ttbr0_el1, x9
    // Flush TLB for the new ASID (simple: full invalidate; correctness over speed).
    tlbi vmalle1
    dsb sy
    isb
1:
    // Load the incoming task's TLS base (TPIDR_EL0) when nonzero.
    ldr x9, [x4, #40]
    cbz x9, 2f
    msr tpidr_el0, x9
2:
    // Restore incoming FP/SIMD state from *new_fpu (x3 was preserved through
    // the ttbr0/tpidr loads, which only touch x9).
    ldp q0,  q1,  [x3, #0]
    ldp q2,  q3,  [x3, #32]
    ldp q4,  q5,  [x3, #64]
    ldp q6,  q7,  [x3, #96]
    ldp q8,  q9,  [x3, #128]
    ldp q10, q11, [x3, #160]
    ldp q12, q13, [x3, #192]
    ldp q14, q15, [x3, #224]
    ldp q16, q17, [x3, #256]
    ldp q18, q19, [x3, #288]
    ldp q20, q21, [x3, #320]
    ldp q22, q23, [x3, #352]
    ldp q24, q25, [x3, #384]
    ldp q26, q27, [x3, #416]
    ldp q28, q29, [x3, #448]
    ldp q30, q31, [x3, #480]
    ldr x10, [x3, #512]
    ldr x11, [x3, #520]
    msr fpsr, x10
    msr fpcr, x11
    // At EL1h, sp IS sp_el1; the mov sp,x1 above already installed the incoming
    // task's kernel stack. Writing sp_el1 here would trap (EC=0 undefined).
    ldp x19, x20, [sp, #16*0]
    ldp x21, x22, [sp, #16*1]
    ldp x23, x24, [sp, #16*2]
    ldp x25, x26, [sp, #16*3]
    ldp x27, x28, [sp, #16*4]
    ldp x29, x30, [sp, #16*5]
    add sp, sp, #(13*8)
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
    /// User TLS base for the incoming task (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp).
    pub tls_base: u64,
}

#[cfg(target_arch = "x86_64")]
extern "C" {
    fn switch_context(old_rsp: *mut u64, new_rsp: u64, old_fpu: *mut u8, new_fpu: *const u8,
                      meta: *const SwitchMeta);
}
#[cfg(target_arch = "aarch64")]
extern "C" {
    fn switch_context(old_sp: *mut u64, new_sp: u64, old_fpu: *mut u8, new_fpu: *const u8,
                      meta: *const SwitchMeta);
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .section .text
    // fn switch_context(old_sp, new_sp, old_fpu, new_fpu, *meta)
    //   a0=old_sp  a1=new_sp  a2/a3 unused  a4=*meta
    // Saves callee-saved s0..s11 (x8,x9,x18..x27) + ra (x1) + sp into *old_sp,
    // installs new_sp, writes satp from meta.cr3 (if nonzero), restores.
    .global switch_context
switch_context:
    addi sp, sp, -112
    sd ra,   0(sp)
    sd s0,   8(sp)
    sd s1,  16(sp)
    sd s2,  24(sp)
    sd s3,  32(sp)
    sd s4,  40(sp)
    sd s5,  48(sp)
    sd s6,  56(sp)
    sd s7,  64(sp)
    sd s8,  72(sp)
    sd s9,  80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)
    mv t0, sp
    sd t0, 0(a0)         // *old_sp = current sp
    // Save outgoing FP state (f0..f31, fcsr, frm) into *old_fpu (a2) when the
    // FPU is enabled (mstatus.FS != 0; cpu::enable_fpu sets FS=Dirty).
    csrr t0, mstatus
    srli t0, t0, 13
    andi t0, t0, 3
    beqz t0, .Lrv_fp_saved
    fsd f0,   0(a2)
    fsd f1,   8(a2)
    fsd f2,  16(a2)
    fsd f3,  24(a2)
    fsd f4,  32(a2)
    fsd f5,  40(a2)
    fsd f6,  48(a2)
    fsd f7,  56(a2)
    fsd f8,  64(a2)
    fsd f9,  72(a2)
    fsd f10, 80(a2)
    fsd f11, 88(a2)
    fsd f12, 96(a2)
    fsd f13,104(a2)
    fsd f14,112(a2)
    fsd f15,120(a2)
    fsd f16,128(a2)
    fsd f17,136(a2)
    fsd f18,144(a2)
    fsd f19,152(a2)
    fsd f20,160(a2)
    fsd f21,168(a2)
    fsd f22,176(a2)
    fsd f23,184(a2)
    fsd f24,192(a2)
    fsd f25,200(a2)
    fsd f26,208(a2)
    fsd f27,216(a2)
    fsd f28,224(a2)
    fsd f29,232(a2)
    fsd f30,240(a2)
    fsd f31,248(a2)
    frcsr t0
    sd t0, 256(a2)
.Lrv_fp_saved:
    mv sp, a1            // switch to new task's stack
    // Load incoming task's satp from meta.cr3 (0 = skip).
    ld t0, 0(a4)
    beqz t0, 1f
    // satp = MODE(8=Sv39)<<60 | PPN. cr3 is already a phys root; set satp.
    li t1, 8
    slli t1, t1, 60
    srli t2, t0, 12
    li t3, 0x0FFFFFFFFFFFF
    and t2, t2, t3
    or t1, t1, t2
    csrw satp, t1
    sfence.vma
1:
    // Restore incoming FP state from *new_fpu (a3) when the FPU is enabled.
    csrr t0, mstatus
    srli t0, t0, 13
    andi t0, t0, 3
    beqz t0, .Lrv_fp_restored
    fld f0,   0(a3)
    fld f1,   8(a3)
    fld f2,  16(a3)
    fld f3,  24(a3)
    fld f4,  32(a3)
    fld f5,  40(a3)
    fld f6,  48(a3)
    fld f7,  56(a3)
    fld f8,  64(a3)
    fld f9,  72(a3)
    fld f10, 80(a3)
    fld f11, 88(a3)
    fld f12, 96(a3)
    fld f13,104(a3)
    fld f14,112(a3)
    fld f15,120(a3)
    fld f16,128(a3)
    fld f17,136(a3)
    fld f18,144(a3)
    fld f19,152(a3)
    fld f20,160(a3)
    fld f21,168(a3)
    fld f22,176(a3)
    fld f23,184(a3)
    fld f24,192(a3)
    fld f25,200(a3)
    fld f26,208(a3)
    fld f27,216(a3)
    fld f28,224(a3)
    fld f29,232(a3)
    fld f30,240(a3)
    fld f31,248(a3)
    ld t0, 256(a3)
    fscsr t0
.Lrv_fp_restored:
    // Point mscratch at THIS task's kernel-stack top so a trap taken while it
    // runs builds its TrapFrame on its own stack. Without this every task shared
    // one _exc_stack_top, so a preempting task's trap overwrote the previous
    // task's saved frame and the resume mret'd through a corrupt frame (bootinit
    // stalled right after spawning the fs once blk preempted it).
    ld t0, 24(a4)        // meta.kstack_top
    beqz t0, 2f
    csrw mscratch, t0
2:
    // Load the incoming task's TLS base (tp) when nonzero.
    ld t0, 40(a4)
    beqz t0, 3f
    mv tp, t0
3:
    ld ra,   0(sp)
    ld s0,   8(sp)
    ld s1,  16(sp)
    ld s2,  24(sp)
    ld s3,  32(sp)
    ld s4,  40(sp)
    ld s5,  48(sp)
    ld s6,  56(sp)
    ld s7,  64(sp)
    ld s8,  72(sp)
    ld s9,  80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 112
    ret
"#
);

#[cfg(target_arch = "riscv64")]
extern "C" {
    fn switch_context(old_sp: *mut u64, new_sp: u64, old_fpu: *mut u8, new_fpu: *const u8,
                      meta: *const SwitchMeta);
}

// ---- Task bootstrap: first code a freshly scheduled task runs (in ring 0). ----
#[no_mangle]
pub extern "C" fn task_bootstrap() -> ! {
    // Reached after switch_context dispatches this task on whatever core runs it.
    let me = cur();
    let (cr3, entry, user_rsp, start_arg, tf) = { let t = task(me); (t.cr3, t.entry, t.user_rsp, t.start_arg, t.trap_frame) };
    // A task with a bound shared trap-frame page starts from that FULL register
    // frame (fork/exec/signal need all GPRs, not just entry/stack/arg). The
    // handler fills the frame before the first resume.
    if tf != 0 {
        let mut w = [0u64; TF_PAGE_WORDS];
        read_trap_page(tf, &mut w);
        // Only use the shared frame if the handler has initialised it (a nonzero
        // PC): an empty page means "use the entry/stack/arg from TCB_CREATE".
        if w[crate::arch::UNIX_PC_IDX] != 0 {
            unsafe { user::enter_user_frame(cr3, w.as_ptr()) }
        } else {
            unsafe { user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
        }
    } else {
        unsafe { user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
    }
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

/// Current preferred core of a task (0xff = pooled).
pub fn pref_cpu_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS { return 0xff; }
    task(tid).pref_cpu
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
        crate::object::release_task_objects(tid);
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

/// seL4 TCB_Suspend: suspend a live task (runnable or blocked). A suspended
/// task is removed from its endpoint wait queues and its run queue; blocked
/// waiters on it get the normal abort treatment if it was a server. A later
/// TCB_Resume restarts it from where it was suspended (saved kctx), not from
/// entry. Returns true if the task was live.
pub fn suspend_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let p = task(tid).pref_cpu as usize;
    if p < MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    match t.state {
        ST_UNUSED | ST_DEAD | ST_FAULTED | ST_UNIX_SYSCALL => return false,
        _ => {}
    }
    // Remove from endpoint queues so a peer cannot rendezvous with it while
    // suspended.
    ipc_block::dequeue_from_eps(tid);
    rq_remove_locked(tid);
    t.state = ST_SUSPENDED;
    t.blk_kind = 0;
    true
}

/// Wake a task blocked in send/recv (used by Endpoint_YieldTo).
pub fn wake_task(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::sched_lock();
    wake(tid);
}

/// Public wrapper to release a PMM kernel stack (used by spawn_with_tcb when
/// switching a task onto its TCB object's untyped-backed stack).
pub fn free_kstack_pub(phys: u64) { free_kstack(phys); }

/// Re-initialise task `tid`'s saved kernel context on stack base `kphys`.
pub fn init_task_kstack_on(tid: usize, kphys: u64) {
    if tid == 0 || tid >= MAX_TASKS || kphys == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    let top = (kphys + KSTACK as u64) & !0xF;
    t.kstack_phys = kphys;
    t.kstack_top = top;
    init_task_kstack(t, kphys, top);
}

/// Bind an existing task to a kernel stack owned by a TCB object (physical
/// base `kphys`, `KSTACK` bytes). Used when a thread is spawned from a retyped
/// TCB object: the object's untyped page backs the stack, so the task does not
/// allocate/release its own. Re-initialises the task's saved context and stack
/// top just like a fresh allocation.
pub fn set_task_kstack(tid: usize, kphys: u64) -> bool {
    if tid == 0 || tid >= MAX_TASKS || kphys == 0 { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    let top = (kphys + KSTACK as u64) & !0xF;
    t.kstack_phys = kphys;
    t.kstack_top = top;
    let _ = top;
    true
}

/// Initialise a task's kernel context on its freshly-allocated stack: 6 zeroed
/// callee-saved registers then the task_bootstrap return address, with kctx
/// pointing at them so switch_context restores into task_bootstrap.
fn init_task_kstack(t: &mut Task, phys: u64, top: u64) {
    t.kstack_phys = phys;
    t.kstack_top = top;
    #[cfg(target_arch = "x86_64")]
    {
        let ret_slot = (top - 8) as *mut u64;
        unsafe {
            *ret_slot = task_bootstrap as usize as u64;
            for k in 0..6 { *((top - 16 - k * 8) as *mut u64) = 0; }
        }
        t.kctx = top - 56;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // switch_context saves/restores 13 quadwords (sub sp,#104): x19..x28 at
        // [sp+0..72], x29 at [sp+80], x30 at [sp+88]; then add sp,#104; ret (x30).
        // So kctx = top-104, and x30 (return into task_bootstrap) lives at kctx+88.
        let frame = (top - 104) as *mut u64;
        unsafe {
            for k in 0..13 { *frame.add(k) = 0; }
            *frame.add(11) = task_bootstrap as usize as u64; // x29:zero, x30 at idx 11
        }
        t.kctx = top - 104;
    }
    #[cfg(target_arch = "riscv64")]
    {
        // riscv switch_context does `addi sp,sp,-112`, saves ra at [sp+0], s0..s11 at
        // [sp+8..96], then restores and `addi sp,sp,112; ret` (jumps to ra). So
        // kctx = top-112 and ra (return into task_bootstrap) lives at kctx+0.
        let frame = (top - 112) as *mut u64;
        unsafe {
            for k in 0..14 { *frame.add(k) = 0; }
            *frame.add(0) = task_bootstrap as usize as u64; // ra
        }
        t.kctx = top - 112;
    }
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

/// seL4 remoteTCBStall: a core can be asked to stop running its current user
/// task (switch to its idle/scheduler loop) before another core modifies that
/// task's TCB. STALL_REQ[c] is set by the requester; the target core checks it
/// in its timer/IPI handler and enters schedule() (away from user code), then
/// sets STALL_ACK[c]. The requester waits for STALL_ACK with a bounded spin so a
/// wedged target cannot deadlock the kernel (falls back to the normal path).
static STALL_REQ: [Pad64<core::sync::atomic::AtomicBool>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
];
static STALL_ACK: [Pad64<core::sync::atomic::AtomicBool>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
];

/// Target-core side: called from the timer/IPI path. If a stall was requested
/// for this core AND we interrupted user code (or are idle), acknowledge and
/// report that the caller should reschedule away from user mode. If we are in a
/// kernel critical section we leave the request pending: the requester retries
/// on the target's next user-mode tick, so the kernel is never preempted inside
/// a lock (no deadlock window).
pub fn service_stall_request(from_user: bool) -> bool {
    let me = crate::smp::this_cpu() & (MAX_CORES - 1);
    if !STALL_REQ[me].0.load(core::sync::atomic::Ordering::Acquire) { return false; }
    if !from_user { return false; }
    STALL_ACK[me].0.store(true, core::sync::atomic::Ordering::Release);
    STALL_REQ[me].0.store(false, core::sync::atomic::Ordering::Release);
    true
}

/// Requester side: ask every other core (or just `target_core` if Some) to stop
/// running user code and wait (bounded) for acknowledgement. Used before
/// modifying another task's TCB fields from this core (seL4 remoteTCBStall).
/// Returns true if all targeted cores acknowledged.
pub fn remote_stall(target_core: Option<usize>) -> bool {
    let me = crate::smp::this_cpu();
    if me == 0 && target_core == Some(0) { return true; }
    let mut targets: [usize; MAX_CORES] = [usize::MAX; MAX_CORES];
    let mut n = 0usize;
    match target_core {
        Some(c) => {
            if c != me && c < MAX_CORES {
                targets[0] = c; n = 1;
            }
        }
        None => {
            for c in 0..MAX_CORES {
                if c == me { continue; }
                let tid = unsafe { CUR_BY_CORE[c].0 };
                if tid == 0 { continue; }
                targets[n] = c; n += 1;
            }
        }
    }
    if n == 0 { return true; }
    for k in 0..n {
        let c = targets[k];
        STALL_ACK[c].0.store(false, core::sync::atomic::Ordering::Release);
        STALL_REQ[c].0.store(true, core::sync::atomic::Ordering::Release);
        crate::arch::send_tlb_shootdown(c); // wake the target into its IPI handler
    }
    let mut ok = true;
    for k in 0..n {
        let c = targets[k];
        // Bounded wait: the target acks on its next user-mode timer tick (100 Hz)
        // or immediately if the IPI interrupts user code. If it is inside a long
        // kernel path we give up after ~50 ms rather than risk a stall.
        let mut spins = 0u32;
        while !STALL_ACK[c].0.load(core::sync::atomic::Ordering::Acquire) {
            core::hint::spin_loop();
            spins += 1;
            if spins > 40_000_000 {
                if !STALL_ACK[c].0.load(core::sync::atomic::Ordering::Acquire) { ok = false; }
                break;
            }
        }
        STALL_REQ[c].0.store(false, core::sync::atomic::Ordering::Release);
    }
    ok
}

/// Global TLB-shootdown epoch and per-core acknowledgement (seL4 SMP
/// `ipi_remote_call` semantics). The initiator bumps TLB_EPOCH (release) after
/// writing the page table, sends IPIs, and waits until every target core has
/// flushed and published an ack >= that epoch. A core that handles an IPI loads
/// the epoch (acquire — synchronises with the initiator's page-table writes)
/// BEFORE flushing its TLB, then stores the ack.
static TLB_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static TLB_ACK: [Pad64<core::sync::atomic::AtomicU64>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];

/// Called by a core's TLB-shootdown interrupt handler BEFORE it flushes: load
/// the current epoch with acquire ordering so any page-table writes published
/// before the epoch bump are visible to this core before the flush.
pub fn tlb_shootdown_begin() -> u64 {
    TLB_EPOCH.load(core::sync::atomic::Ordering::Acquire)
}
/// Called by the TLB-shootdown interrupt handler AFTER flushing.
pub fn tlb_shootdown_ack(epoch: u64) {
    let me = crate::smp::this_cpu() & (MAX_CORES - 1);
    let a = &TLB_ACK[me].0;
    let mut cur = a.load(core::sync::atomic::Ordering::Relaxed);
    while cur < epoch {
        match a.compare_exchange(cur, epoch,
            core::sync::atomic::Ordering::Release, core::sync::atomic::Ordering::Relaxed) {
            Ok(_) => break,
            Err(v) => cur = v,
        }
    }
}

/// Invalidate TLB entries for VSpace `root` (canonical `pcid`) on every core,
/// SYNCHRONOUSLY: on return every core that currently runs this VSpace has
/// flushed it. Used for unmap / protect / replacement of an existing mapping
/// (seL4: revocation and permission changes take effect globally before the
/// invocation returns). Fresh maps into non-present slots use the generation-
/// only fast path and do NOT call this (issue #23).
pub fn shootdown_vspace_sync(root: u64, pcid: u16) {
    if root == 0 { return; }
    let me = crate::smp::this_cpu();
    // Local core: if the current address space is `root`, flush it now.
    #[cfg(target_arch = "x86_64")]
    if crate::paging::read_cr3() == root {
        crate::paging::flush_current_tlb();
    }
    #[cfg(not(target_arch = "x86_64"))]
    if root == crate::arch::read_space() {
        crate::arch::tlb_flush_all();
    }
    let _ = pcid;
    // Remote targets come from the per-VSpace TLB bitmap (seL4 x86 tlb_bitmap):
    // the mask of cores that have this VSpace currently loaded, maintained on
    // every context switch. Excludes this core. Cleared bits are racy only in
    // the safe direction (a core that switches in after we read the mask bumps
    // the generation and forces a flush on its switch; a core that switches out
    // needs no flush).
    let mask = (crate::object::vspace_tlbbitmap(root) & !(1u64 << (me & 63))) as u32;
    if mask == 0 { return; }
    let epoch = TLB_EPOCH.fetch_add(1, core::sync::atomic::Ordering::AcqRel) + 1;
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            crate::arch::send_tlb_shootdown(c);
        }
    }
    // Wait for every targeted core to flush. The target's handler acks with an
    // epoch >= ours (possibly from a coalesced later request, which by the
    // acquire/release ordering also covered our page-table writes).
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            while TLB_ACK[c].0.load(core::sync::atomic::Ordering::Acquire) < epoch {
                core::hint::spin_loop();
            }
        }
    }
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
        // Update the per-VSpace TLB bitmap: this core no longer has prev's
        // address space loaded, and now has next's.
        if prev != 0 && task(prev).cr3 != 0 { crate::object::vspace_switch_out(task(prev).cr3, c); }
        CUR_BY_CORE[c].0 = next;
        let (new_cr3, new_pcid, ntop) = if next == 0 {
            (IDLE_CR3[c], 0u16, task(0).kstack_top)
        } else {
            let n = task(next);
            // PCID is a property of the VSpace (ASID), shared by every task in it.
            (n.cr3, crate::object::vspace_pcid(n.cr3), n.kstack_top)
        };
        if next != 0 && new_cr3 != 0 { crate::object::vspace_switch_in(new_cr3, c); }
        // If the incoming VSpace was mutated since this task last ran, force a
        // TLB flush on this switch (PCID 0, no NOFLUSH).
        let need_flush = next != 0 && new_cr3 != 0
            && crate::object::vspace_tlb_gen(new_cr3) != task(next).tlb_seen;
        if need_flush { task_mut(next).tlb_seen = crate::object::vspace_tlb_gen(new_cr3); }
        let meta = SwitchMeta {
            cr3: if new_cr3 != 0 {
                if need_flush { paging::cr3_value(new_cr3, 0) } else { paging::cr3_value(new_cr3, new_pcid) }
            } else { 0 },
            tss_rsp0_addr: gdt::tss_rsp0_addr(me),
            gs_rsp_addr: crate::smp::gs_rsp_addr(me),
            kstack_top: ntop,
            fpu_flags: (if prev != 0 && task(prev).fpu_disabled { 1 } else { 0 })
                     | (if next != 0 && task(next).fpu_disabled { 2 } else { 0 })
                     | (if xsave_on() { 4 } else { 0 }),
            tls_base: if next != 0 { task(next).tls_base } else { 0 },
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
                if prev != 0 && task(prev).cr3 != 0 { crate::object::vspace_switch_out(task(prev).cr3, c); }
                CUR_BY_CORE[c].0 = next;
                // Idle (task 0) uses this core's saved idle CR3, NOT TASKS[0].cr3:
                // TASKS[0].cr3 is only meaningful on the BSP (set by run()); on an
                // AP it is 0, and loading CR3=0 would fault. Each core has its own
                // idle address space recorded in IDLE_CR3.
                let (new_cr3, new_pcid, ntop) = if next == 0 {
                    (IDLE_CR3[c], 0u16, task(0).kstack_top)
                } else {
                    let n = task(next);
                    (n.cr3, crate::object::vspace_pcid(n.cr3), n.kstack_top)
                };
                if next != 0 && new_cr3 != 0 { crate::object::vspace_switch_in(new_cr3, c); }
                let need_flush = next != 0 && new_cr3 != 0
                    && crate::object::vspace_tlb_gen(new_cr3) != task(next).tlb_seen;
                if need_flush { task_mut(next).tlb_seen = crate::object::vspace_tlb_gen(new_cr3); }
                let meta = SwitchMeta {
                    cr3: if new_cr3 != 0 {
                        if need_flush { paging::cr3_value(new_cr3, 0) } else { paging::cr3_value(new_cr3, new_pcid) }
                    } else { 0 },
                    tss_rsp0_addr: gdt::tss_rsp0_addr(me),
                    gs_rsp_addr: crate::smp::gs_rsp_addr(me),
                    kstack_top: ntop,
                    fpu_flags: (if prev != 0 && task(prev).fpu_disabled { 1 } else { 0 })
                             | (if next != 0 && task(next).fpu_disabled { 2 } else { 0 })
                             | (if xsave_on() { 4 } else { 0 }),
                    tls_base: if next != 0 { task(next).tls_base } else { 0 },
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
    // A remote stall request takes precedence: the timer interrupted user code,
    // so it is safe to acknowledge and yield the current task.
    let _ = service_stall_request(true);
    schedule();
}

/// Kill the current task and reschedule away (never returns to it).
/// Remove `tid` from any endpoint wait-queue it might be sitting in (called when
/// a task dies so a later peer can't wake a dead task). Caller holds SCHED.
fn dequeue_from_eps_locked(tid: usize) {
    // Endpoint wait queues are owned by Endpoint objects in the object table.
    ipc_block::dequeue_from_eps(tid);
}

pub fn kill_current() -> ! {
    {
        let _l = crate::sync::sched_lock();
        let c = cur();
        if c != 0 {
            // `c` is RUNNING (we are it), so it is on NO endpoint queue — a blocked
            // task is the only kind enqueued. Skipping the all-endpoints scan avoids
            // mutating other cores' endpoint queues under this core's lock.
            task_mut(c).state = ST_DEAD;
            // seL4 finalise: release the Tcb/SC/Notification object back-pointers
            // to this dead slot.
            crate::object::release_task_objects(c);
        }
    }
    schedule();
    loop {
        unsafe { arch_idle() }
    }
}

/// Register `child`'s shared-trap-frame delegation handler: `handler` with its
/// Notification cap at slot `notif_slot` in the handler's cap table. Used when
/// the child has a trap-frame page bound (syscall delegation, delegated
/// faults). Returns true on success. Fault supervision of tasks without a trap
/// frame goes through the seL4 fault endpoint (`set_fault_endpoint`).
pub fn set_handler(child: usize, handler: usize, notif_slot: i16) -> bool {
    if child == 0 || child >= MAX_TASKS || handler == 0 || handler >= MAX_TASKS {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    if task(child).state == ST_UNUSED {
        return false;
    }
    task_mut(child).handler_tid = handler as i16;
    task_mut(child).handler_notif = notif_slot;
    true
}

/// Clear a task's trap-frame delegation handler binding.
pub fn clear_handler(child: usize) {
    if child == 0 || child >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(child);
    t.handler_tid = -1;
    t.handler_notif = -1;
}

/// Register (or clear, ep_id=0) the fault endpoint of task `tid` (seL4
/// TCB.SetFaultEndpoint). Caller holds SCHED via the wrapper.
pub fn set_fault_endpoint(child: usize, ep_id: u64) -> bool {
    if child == 0 || child >= MAX_TASKS { return false; }
    let p = task(child).pref_cpu as usize;
    if p < MAX_CORES && p != crate::smp::this_cpu() && task(child).state == ST_RUNNABLE {
        let _ = remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    if task(child).state == ST_UNUSED { return false; }
    task_mut(child).fault_ep = ep_id;
    true
}

/// Register (or clear, ep_id=0) the timeout endpoint of task `tid` (seL4 MCS
/// TCB_SetTimeoutEndpoint).
pub fn set_timeout_endpoint(child: usize, ep_id: u64) -> bool {
    if child == 0 || child >= MAX_TASKS { return false; }
    let p = task(child).pref_cpu as usize;
    if p < MAX_CORES && p != crate::smp::this_cpu() && task(child).state == ST_RUNNABLE {
        let _ = remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    if task(child).state == ST_UNUSED { return false; }
    task_mut(child).timeout_ep = ep_id;
    true
}

/// Deliver a Timeout fault to `c`'s timeout endpoint (if someone is waiting on
/// it). Caller MUST hold the SCHED lock (wake_sleepers timer path).
pub fn route_timeout_fault_locked(c: usize) -> bool {
    let ep_id = task(c).timeout_ep;
    if ep_id == 0 { return false; }
    if crate::object::endpoint_index(ep_id).is_none() { return false; }
    let e = crate::sched::ipc_block::ep_obj_mut(ep_id);
    let rid = match e.receivers.pop() {
        Some(r) => r,
        None => return false, // nobody listening: fall back to timeout return
    };
    crate::sched::ipc_block::clear_queue_slot_pub(rid, false);
    let mut msg = Msg::empty();
    msg.words[0] = 3; // Timeout
    msg.words[1] = 0;
    msg.words[2] = 0;
    msg.words[3] = 0;
    msg.len = 4;
    let t = task_mut(c);
    t.call_seq = t.call_seq.wrapping_add(1);
    msg.reply_to = c as i16;
    msg.reply_ep = 0;
    t.faulting = true;
    t.fault_addr = 0;
    t.fault_rip = 0;
    t.fault_err = 3;
    t.call_status = CALL_STATUS_TIMEOUT;
    t.state = ST_BLOCKED;
    t.blk_kind = crate::sched::ipc_block::BLK_REPLY;
    t.msg_nwords = 4;
    crate::sched::ipc_block::deliver_pub(c, rid, &msg);
    let rt = task_mut(rid);
    rt.state = ST_RUNNABLE;
    rq_enqueue_locked(rid);
    true
}

/// Route a fault to `tid`'s fault endpoint as a one-shot IPC Call. The fault
/// message is [1=VM fault | 2=user exception, addr, rip, err], with the reply
/// capability installed on the receiving handler's TCB. Returns true if
/// delivered/queued (caller parks the task).
fn route_fault_to_endpoint(c: usize, addr: u64, rip: u64, err: u64) -> bool {
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(c);
    let ep_id = t.fault_ep;
    if ep_id == 0 { return false; }
    if crate::object::endpoint_index(ep_id).is_none() { return false; }
    t.fault_addr = addr;
    t.fault_rip = rip;
    t.fault_err = err;
    t.faulting = true;
    t.call_seq = t.call_seq.wrapping_add(1);
    let mut msg = Msg::empty();
    msg.words[0] = if addr != 0 { 1 } else { 2 };
    msg.words[1] = addr;
    msg.words[2] = rip;
    msg.words[3] = err;
    msg.len = 4;
    // seL4 fault badge: the fault message carries the faulting thread's tid as
    // its badge so one handler endpoint can demultiplex faults from many tasks
    // (the handler reads it with SYS_MSG_BADGE).
    msg.badge = c as u64;
    msg.reply_to = c as i16;
    msg.reply_ep = 0;
    // Park the faulting task waiting for the handler's reply (same one-shot
    // reply-capability machinery as Call).
    t.state = ST_BLOCKED;
    t.blk_kind = crate::sched::ipc_block::BLK_REPLY;
    t.blk_ep = 0;
    t.msg_nwords = 4;
    let e = crate::sched::ipc_block::ep_obj_mut(ep_id);
    if let Some(rid) = e.receivers.pop() {
        crate::sched::ipc_block::clear_queue_slot_pub(rid, false);
        crate::sched::ipc_block::deliver_pub(c, rid, &msg);
        let rt = task_mut(rid);
        rt.state = ST_RUNNABLE;
        rq_enqueue_locked(rid);
    } else {
        t.msg = msg;
        e.senders.push(c);
        t.queued_send_ep = crate::object::endpoint_index(ep_id).map(|i| i as i32).unwrap_or(NO_EP);
    }
    true
}

/// Handle a fatal fault taken by the current task. If it has a fault endpoint,
/// deliver the fault as an IPC Call; else if it has a supervisor, park
/// it in ST_FAULTED, record the fault, and signal the supervisor's notification
/// (so the supervisor can inspect and kill/resume it). Otherwise kill it as
/// before. Never returns if the task is killed; returns to the caller if the
/// caller is not the faulted task's context (we always kill/park the *current*
/// task here, so it never returns to it).
pub fn fault_current(addr: u64, rip: u64, err: u64) {
    let c = cur();
    // seL4 fault endpoint: deliver the fault as a one-shot IPC Call to the
    // handler blocked on the endpoint; park until the handler Replies (or
    // Resumes/kills). Falls through to the trap-frame delegation handler / kill
    // paths if none.
    if c != 0 && task(c).fault_ep != 0 {
        if route_fault_to_endpoint(c, addr, rip, err) {
            schedule();
            return;
        }
    }
    let mut delegated = false;
    if c != 0 && task(c).trap_frame != 0 {
        // Shared-trap-frame delegation: park the task and signal its delegation
        // handler's Notification (the trap frame itself was written by the arch
        // shim before calling here).
        let _l = crate::sync::SCHED.lock();
        let sup = task(c).handler_tid;
        let nslot = task(c).handler_notif;
        if sup >= 0 && nslot >= 0 {
            if let Some(nc) = task(sup as usize).caps.get(nslot as usize) {
                if let crate::cap::ObjKind::Notification(nid) = nc.kind {
                    dequeue_from_eps_locked(c);
                    let t = task_mut(c);
                    t.state = ST_FAULTED;
                    t.fault_addr = addr;
                    t.fault_rip = rip;
                    t.fault_err = err;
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
            dequeue_from_eps_locked(c);
            task_mut(c).state = ST_DEAD;
            crate::object::release_task_objects(c);
            kill_descendants_locked(c);
            // Wake a parent blocked in wait() so it does not hang forever on a
            // child that faulted; report a distinctive non-zero exit status.
            let p = task(c).parent;
            record_exit_locked(p, c, u64::MAX as i64);
            if p >= 0 {
                let pt = task_mut(p as usize);
                if pt.state == ST_BLOCKED && pt.blk_kind == BLK_WAIT {
                    pt.result = u64::MAX;
                    pt.state = ST_RUNNABLE;
                    rq_enqueue_locked(p as usize);
                }
            }
        }
    }
    schedule();
    loop {
        unsafe { arch_idle() }
    }
}

/// Shared trap-frame page layout: the kernel writes the arch TrapFrame (up to
/// TRAP_WORDS u64 words) at the start of the bound Frame, plus a header:
///   [0..TRAP_WORDS)  arch TrapFrame words (opaque; GPR/PC layout is arch-defined)
///   [32]             event kind: 1 = syscall, 2 = fault
///   [33]             fault addr (fault only)
///   [34]             fault err  (fault only)
///   [35]             fault pc   (fault only)
/// The handler (a user-space server holding the same Frame cap) reads the event,
/// edits registers in place, and resumes the task via TCB.Resume.
pub const TF_EVENT: usize = 48;
pub const TF_FAULT_ADDR: usize = 49;
pub const TF_FAULT_ERR: usize = 50;
pub const TF_FAULT_PC: usize = 51;
/// Total u64 words used in the shared trap-frame page (max arch TrapFrame + header).
pub const TF_PAGE_WORDS: usize = 64;
pub const TF_EVENT_SYSCALL: u64 = 1;
pub const TF_EVENT_FAULT: u64 = 2;

/// True if `tid` has a shared trap-frame page bound (syscall delegation).
pub fn is_delegated(tid: usize) -> bool {
    tid != 0 && tid < MAX_TASKS && task(tid).trap_frame != 0
}

/// Bind (or clear, phys=0) the shared trap-frame page for `tid`.
pub fn set_trap_frame(tid: usize, phys: u64) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).trap_frame = phys & !0xfff;
    true
}

/// Write the arch trap frame words + event header into `tid`'s shared trap page.
fn write_trap_page(tid: usize, phys: u64, words: &[u64], event: u64, fault: Option<(u64,u64,u64)>) {
    let n = crate::arch::TRAP_WORDS.min(words.len());
    let p = phys as *mut u64;
    unsafe {
        for i in 0..n { core::ptr::write_volatile(p.add(i), words[i]); }
        core::ptr::write_volatile(p.add(TF_EVENT), event);
        let (a, e, pc) = fault.unwrap_or((0, 0, 0));
        core::ptr::write_volatile(p.add(TF_FAULT_ADDR), a);
        core::ptr::write_volatile(p.add(TF_FAULT_ERR), e);
        core::ptr::write_volatile(p.add(TF_FAULT_PC), pc);
    }
}

/// Read the arch trap frame words back out of `tid`'s shared trap page.
fn read_trap_page(phys: u64, words: &mut [u64]) {
    let n = crate::arch::TRAP_WORDS.min(words.len());
    let p = phys as *const u64;
    unsafe {
        for i in 0..n { words[i] = core::ptr::read_volatile(p.add(i)); }
    }
}

/// Called from the arch syscall shim when the running task has a shared trap
/// frame. Writes the frame + event into the shared page, parks the task, and
/// signals the supervisor's notification. Returns true if parked.
pub fn delegate_syscall_park(words: &[u64]) -> bool {
    let c = cur();
    if c == 0 { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task(c);
    let phys = t.trap_frame;
    if phys == 0 { return false; }
    let sup = t.handler_tid;
    let nslot = t.handler_notif;
    if sup < 0 || nslot < 0 { return false; }
    let nid = match task(sup as usize).caps.get(nslot as usize) {
        Some(nc) => match nc.kind { crate::cap::ObjKind::Notification(id) => id, _ => return false },
        None => return false,
    };
    write_trap_page(c, phys, words, TF_EVENT_SYSCALL, None);
    dequeue_from_eps_locked(c);
    task_mut(c).state = ST_UNIX_SYSCALL;
    signal_notif_locked(nid);
    true
}

fn signal_notif_locked(nid: u64) {
    if let Some(w) = crate::object::notify(nid) {
        let st = task_mut(w);
        if st.state == ST_BLOCKED {
            st.state = ST_RUNNABLE;
            rq_enqueue_locked(w);
        }
    }
}

/// Resume a task parked in ST_UNIX_SYSCALL (syscall delegation): reload the
/// arch trap frame from its shared page (the handler edited it in place),
/// advance the saved PC past the syscall instruction, and enqueue it.
pub fn resume_delegated(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_UNIX_SYSCALL { return false; }
    let phys = t.trap_frame;
    if phys != 0 {
        let mut w = [0u64; TF_PAGE_WORDS];
        read_trap_page(phys, &mut w);
        let pi = crate::arch::UNIX_PC_IDX;
        if pi < w.len() {
            w[pi] = w[pi].wrapping_add(crate::arch::UNIX_SYSCALL_LEN);
        }
        let n = crate::arch::TRAP_WORDS.min(w.len());
        let p = phys as *mut u64;
        unsafe { for i in 0..n { core::ptr::write_volatile(p.add(i), w[i]); } }
    }
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    rq_enqueue_locked(tid);
    true
}

/// Called from the arch fault shim when the faulting task has a shared trap
/// frame: write the interrupted frame + fault event into the shared page, then
/// park the task via the normal fault-delegation path (which notifies the
/// supervisor).
pub fn delegate_fault_park(words: &[u64], addr: u64, rip: u64, err: u64) {
    let c = cur();
    if c != 0 {
        let phys = task(c).trap_frame;
        if phys != 0 {
            write_trap_page(c, phys, words, TF_EVENT_FAULT, Some((addr, err, rip)));
        }
    }
    fault_current(addr, rip, err);
}

/// Resume a faulted task: reload the trap frame from the shared page (the
/// handler may have edited registers/PC) and enqueue it.
pub fn resume_delegated_fault(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_FAULTED { return false; }
    // Do NOT advance the PC: the handler either fixed the faulting page (re-execute
    // the instruction) or wrote a new PC into the shared frame, which the arch
    // shim reloads on resume (seL4: Resume uses the TCB register context as-is).
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    rq_enqueue_locked(tid);
    true
}

/// Write `n` words into `tid`'s shared trap-frame page (seL4 WriteRegisters).
/// Returns false if the task has no shared trap frame.
pub fn write_delegated_frame(tid: usize, words: &[u64], n: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let phys = task(tid).trap_frame;
    if phys == 0 { return false; }
    let k = core::cmp::min(n, crate::arch::TRAP_WORDS).min(words.len());
    let p = phys as *mut u64;
    unsafe { for i in 0..k { core::ptr::write_volatile(p.add(i), words[i]); } }
    true
}

/// The user TLS base of `tid` (seL4 TCB_GetTLSBase analogue).
pub fn get_tls_base(tid: usize) -> Option<u64> {
    if tid == 0 || tid >= MAX_TASKS { return None; }
    Some(task(tid).tls_base)
}

/// Exit code of a dead task, None if still alive/unused.
pub fn task_exit_code_opt(tid: usize) -> Option<u64> {
    if tid == 0 || tid >= MAX_TASKS { return None; }
    let t = task(tid);
    if t.state == ST_DEAD { Some(t.exit_code as u64) } else { None }
}

/// The arch trap frame words of a delegated task (for the shim to apply on
/// resume). Reads the shared page.
pub fn delegated_frame(tid: usize) -> Option<[u64; TF_PAGE_WORDS]> {
    if tid == 0 || tid >= MAX_TASKS { return None; }
    let phys = task(tid).trap_frame;
    if phys == 0 { return None; }
    let mut w = [0u64; TF_PAGE_WORDS];
    read_trap_page(phys, &mut w);
    Some(w)
}

/// Read fault info of a parked ST_FAULTED task: (addr, rip, err). Returns false
/// if the task is not currently faulted.
pub fn fault_info(tid: usize) -> Option<(u64, u64, u64)> {
    if tid == 0 || tid >= MAX_TASKS {
        return None;
    }
    let t = task(tid);
    if t.state == ST_FAULTED || t.faulting {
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
    // Cross-core teardown: ask the core currently running this task to yield
    // out of user mode first (seL4 remoteTCBStall), so its TCB is not being
    // used concurrently while we mark it dead and wake its waiters.
    {
        let p = task(tid).pref_cpu as usize;
        if p < MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
            let _ = remote_stall(Some(p));
        }
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_UNUSED || t.state == ST_DEAD {
        return false;
    }
    dequeue_from_eps_locked(tid);
    t.exit_code = t.exit_code.wrapping_add(0); // keep any recorded code
    // Liveness: if this task held a REPLY CAPABILITY for a caller that has not
    // received its reply yet, the caller is blocked awaiting a reply that will
    // never come. Revoke the reply cap and wake the caller with
    // CALL_STATUS_PEER_DIED so its Call returns an error instead of blocking
    // forever (seL4: destroying the server revokes its reply caps).
    let orphan = t.pending_reply_to;
    t.pending_reply_to = -1;
    t.pending_reply_ep = 0;
    t.pending_reply_seq = 0;
    // Also fail any senders still queued on this task's endpoints: nobody will
    // ever receive them now. We can't attribute an endpoint to a task directly,
    // but a queued sender blocked on an endpoint whose only server just died would
    // hang; we conservatively fail senders that are BLK_REPLY waiting on an endpoint
    // we can resolve — see fail_queued_senders below (bounded, by reply_ep).
    let was_ep = t.blk_ep;
    let _ = was_ep;
    t.state = ST_DEAD;
    // seL4 finalise: release the Tcb/SC/Notification object back-pointers to
    // this dead slot so a recycled task cannot inherit them.
    crate::object::release_task_objects(tid);
    // A dying server that holds a caller's donated scheduling context returns
    // it to the donor (seL4: the SC is not lost when the server dies mid-Call).
    let _ = crate::sched::ipc_block::return_donated_sc_locked(tid);
    if orphan >= 0 {
        let caller = orphan as usize;
        let ct = task_mut(caller);
        if ct.call_server == tid as i16 { ct.call_server = -1; }
        if ct.state == ST_BLOCKED && ct.blk_kind == BLK_REPLY {
            ct.call_status = CALL_STATUS_PEER_DIED;
            ct.result = u64::MAX;
            ct.blk_kind = 0;
            ct.state = ST_RUNNABLE;
            rq_enqueue_locked(caller);
        }
    }
    // A parent blocked in wait() must be woken when its child is killed (or
    // faults / exits), otherwise it would block forever. The exit is also kept
    // in the pending exit table for a parent that waits later.
    {
        let p = task(tid).parent;
        record_exit_locked(p, tid, task(tid).exit_code);
        if p >= 0 {
            let pt = task_mut(p as usize);
            if pt.state == ST_BLOCKED && pt.blk_kind == BLK_WAIT {
                pt.result = task(tid).exit_code as u64;
                pt.state = ST_RUNNABLE;
                rq_enqueue_locked(p as usize);
            }
        }
    }
    // Zone/subtree teardown: when a task dies, its children are killed too (their
    // own children are killed recursively). This is what makes a zone manager's
    // death reclaim its whole zone subtree — no orphan tasks left behind, and a
    // foreign task can never keep running under a dead owner.
    kill_children_locked(tid);
    true
}

/// Kill every task whose `parent == tid` (recursively). Caller holds SCHED lock.
pub fn kill_descendants_locked(tid: usize) { kill_children_locked(tid); }
fn kill_children_locked(tid: usize) {
    for i in 1..MAX_TASKS {
        if i == tid { continue; }
        let is_child = task(i).parent as usize == tid;
        if !is_child { continue; }
        let st = task(i).state;
        if st == ST_UNUSED || st == ST_DEAD { continue; }
        dequeue_from_eps_locked(i);
        {
            let c = task_mut(i);
            let orphan = c.pending_reply_to;
            c.pending_reply_to = -1;
            c.pending_reply_ep = 0;
            c.pending_reply_seq = 0;
            c.state = ST_DEAD;
            let cp = c.parent;
            let cc = c.exit_code;
            record_exit_locked(cp, i, cc);
            crate::object::release_task_objects(i);
            if orphan >= 0 {
                let caller = orphan as usize;
                let ct = task_mut(caller);
                if ct.call_server == i as i16 { ct.call_server = -1; }
                if ct.state == ST_BLOCKED && ct.blk_kind == BLK_REPLY {
                    ct.call_status = CALL_STATUS_PEER_DIED;
                    ct.result = u64::MAX;
                    ct.blk_kind = 0;
                    ct.state = ST_RUNNABLE;
                    rq_enqueue_locked(caller);
                }
            }
        }
        kill_children_locked(i);
    }
}

/// Resume a parked ST_FAULTED task: make it runnable again (e.g. after the
/// supervisor fixed the memory it needed). The task restarts at the faulting
/// instruction (RIP is unchanged — #PF/#GP faults are restartable). Returns true
/// if the task was faulted.
pub fn resume_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    {
        let st = task(tid).state;
        if st == ST_UNIX_SYSCALL { return resume_delegated(tid); }
    }
    let _l = crate::sync::SCHED.lock();
    // Fault-endpoint parked task: revoke the handler's reply capability for
    // this fault and wake the task (seL4 TCB.Resume on a faulting thread).
    if task(tid).faulting && task(tid).state == ST_BLOCKED && task(tid).blk_kind == BLK_REPLY {
        let srv = task(tid).call_server;
        task_mut(tid).call_server = -1;
        task_mut(tid).faulting = false;
        if srv >= 0 && (srv as usize) < MAX_TASKS {
            let st = task_mut(srv as usize);
            if st.pending_reply_to == tid as i16 {
                st.pending_reply_to = -1;
                st.pending_reply_ep = 0;
                st.pending_reply_seq = 0;
            }
        }
        let t = task_mut(tid);
        t.state = ST_RUNNABLE;
        t.blk_kind = 0;
        rq_enqueue_locked(tid);
        return true;
    }
    let t = task_mut(tid);
    if t.state != ST_FAULTED {
        return false;
    }
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    rq_enqueue_locked(tid);
    true
}

/// Reset a task slot to the clean `Task::new()` state after it has been fully
/// torn down, ready for reuse. Every per-task field must reset: a slot that is
/// recycled while retaining e.g. a previous task's TLS base (a non-canonical
/// test value) would make switch_context write that value into IA32_FS_BASE
/// and take a kernel #GP on the next switch. `Task::new()` starts in
/// ST_UNUSED and resets caps/fpu/wait links/scheduling context/rep state.
/// Drop any uncollected exit record for `child` (its tid is being reused by a
/// new task, so a later wait must refer to the new occupant, not the old exit).
pub fn clear_exit_for_child(child: usize) {
    let _l = EXIT_LOCK.lock();
    unsafe {
        for r in EXIT_RECS.iter_mut() {
            if r.child == child as i16 { *r = EMPTY_EXIT; }
        }
    }
}

pub fn reset_task_slot(t: &mut Task) {
    *t = Task::new();
}

/// Reclaim address spaces of dead tasks whose CR3 is not the currently active
/// one. Called from a safe context (the idle loop) so we never free page tables
/// the CPU is actively using.
// ---- pending exit records -------------------------------------------------
// A dead task's slot is reclaimed immediately (so the fixed TASKS table never
// leaks), but its parent may still call SYS_WAIT: the exit code and the
// (parent, child) relationship survive in this small table until collected.
#[derive(Clone, Copy)]
struct ExitRec { parent: i16, child: i16, code: i64 }
const EMPTY_EXIT: ExitRec = ExitRec { parent: -1, child: -1, code: 0 };
static mut EXIT_RECS: [ExitRec; MAX_TASKS] = [EMPTY_EXIT; MAX_TASKS];
/// Dedicated lock for EXIT_RECS. Callers of `record_exit_locked` hold their
/// per-core scheduler lock while waiters (take_exit/has_exit_record) ran under
/// the global SCHED lock — different locks synchronised nothing, so the table
/// was a data race across cores. Every access now synchronises on EXIT_LOCK.
static EXIT_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

/// Record the exit of `child` for its parent (caller holds SCHED).
pub fn record_exit_locked(parent: i16, child: usize, code: i64) {
    if parent < 0 { return; }
    let _l = EXIT_LOCK.lock();
    unsafe {
        for r in EXIT_RECS.iter_mut() {
            if r.parent == parent && r.child == child as i16 { r.code = code; return; }
        }
        for r in EXIT_RECS.iter_mut() {
            if r.parent < 0 { *r = ExitRec { parent, child: child as i16, code }; return; }
        }
        // Table full: overwrite the first record.
        EXIT_RECS[0] = ExitRec { parent, child: child as i16, code };
    }
}

/// Consume a pending exit record for (parent, child). Returns the exit code.
pub fn take_exit(parent: usize, child: usize) -> Option<i64> {
    let _l = EXIT_LOCK.lock();
    unsafe {
        for r in EXIT_RECS.iter_mut() {
            if r.parent == parent as i16 && r.child == child as i16 {
                let c = r.code; *r = EMPTY_EXIT; return Some(c);
            }
        }
    }
    None
}

/// Is there a pending (uncollected) exit record for child?
pub fn has_exit_record(parent: usize, child: usize) -> bool {
    let _l = EXIT_LOCK.lock();
    unsafe {
        for r in EXIT_RECS.iter() {
            if r.parent == parent as i16 && r.child == child as i16 { return true; }
        }
    }
    false
}

pub fn reclaim_dead() {
    let active = paging::read_cr3();
    let _l = crate::sync::SCHED.lock();
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        // A DEAD task can be reclaimed when its address space is not the active
        // one (so we never free page tables a CPU is using), OR immediately when
        // it SHARES its VSpace (thread_create/shared-thread tasks): their cr3
        // belongs to the parent VSpace and is NOT freed here, and cr3 often
        // equals the active root, which would otherwise keep the slot DEAD
        // forever until the parent's space is switched out.
        let reclaimable = t.state == ST_DEAD && t.cr3 != 0
            && (t.shared_vspace || t.cr3 != active);
        if reclaimable {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            // A task bound to a retyped TCB object uses the object's untyped-backed
            // kernel stack; the untyped owns those pages, so do not free them here.
            if t.tcb_obj == 0 { free_kstack(t.kstack_phys); }
            reset_task_slot(t);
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
pub const MAX_XFER_CAPS: usize = 8;
/// Words carried per IPC message (excludes transferred capabilities).
pub const MSG_WORDS: usize = 8;
/// Max tasks that can be simultaneously queued on one direction of an endpoint.
/// A core can never have more waiting tasks than MAX_TASKS, so this is safe.
const WAIT_MAX: usize = MAX_TASKS;

/// Per-endpoint wait queues: blocked senders and blocked receivers. A real
/// Endpoint object in the object table owns one of these (seL4: the endpoint
/// object holds `epQueue_t`), instead of a fixed static EPS array.
#[derive(Clone, Copy)]
pub struct Endpoint {
    pub senders: WaitQ,   // tasks blocked trying to send
    pub receivers: WaitQ, // tasks blocked trying to receive
}
impl Endpoint {
    pub const fn new() -> Endpoint {
        Endpoint { senders: WaitQ::new(), receivers: WaitQ::new() }
    }
}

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

/// Intrusive FIFO wait queue over TCB prev/next links (seL4 `tcb_queue_t`).
/// O(1) push/pop/remove, no fixed capacity: bounded only by the number of
/// tasks (the links live in the TCB, so a task can be on only one queue).
#[derive(Clone, Copy)]
pub struct WaitQ {
    head: u16, // encoded tid+1, 0 = empty
    tail: u16,
}
impl WaitQ {
    pub const fn new() -> Self { WaitQ { head: 0, tail: 0 } }
    fn link_get(v: u16) -> Option<usize> { if v == 0 { None } else { Some((v - 1) as usize) } }
    fn enc(tid: usize) -> u16 { (tid + 1) as u16 }
    pub fn push(&mut self, tid: usize) {
        if tid == 0 || tid >= MAX_TASKS { return; }
        let t = task_mut(tid);
        t.ep_prev = self.tail;
        t.ep_next = 0;
        if self.tail != 0 {
            if let Some(pt) = Self::link_get(self.tail) { task_mut(pt).ep_next = Self::enc(tid); }
        } else {
            self.head = Self::enc(tid);
        }
        self.tail = Self::enc(tid);
    }
    pub fn pop(&mut self) -> Option<usize> {
        let h = Self::link_get(self.head)?;
        self.remove(h);
        Some(h)
    }
    /// Remove `tid` from this queue in O(1) (uses its prev/next links).
    pub fn remove(&mut self, tid: usize) {
        if tid == 0 || tid >= MAX_TASKS { return; }
        let t = task_mut(tid);
        let prev = t.ep_prev;
        let next = t.ep_next;
        t.ep_prev = 0;
        t.ep_next = 0;
        t.ep_side = 0;
        if prev != 0 {
            if let Some(pt) = Self::link_get(prev) { task_mut(pt).ep_next = next; }
        } else {
            self.head = next;
        }
        if next != 0 {
            if let Some(nt) = Self::link_get(next) { task_mut(nt).ep_prev = prev; }
        } else {
            self.tail = prev;
        }
    }
    pub fn is_empty(&self) -> bool { self.head == 0 }
    /// Iterate the queue head-to-tail, calling `f` for each tid; if `f` returns
    /// false, stop. (Used by cancel_badged_sends / testing.)
    pub fn for_each<F: FnMut(usize) -> bool>(&self, mut f: F) {
        let mut cur = self.head;
        let mut guard = 0usize;
        while cur != 0 && guard < MAX_TASKS + 1 {
            let tid = match Self::link_get(cur) { Some(t) => t, None => break };
            if !f(tid) { break; }
            cur = task(tid).ep_next;
            guard += 1;
        }
    }
}
// ---- Endpoint IPC + process lifecycle (moved to sched/ipc_block.rs) ----
mod ipc_block;
pub use ipc_block::*;

// ---- Scheduler entry: boot context acts as the idle task (task 0). ----
static mut BOOT_CR3: u64 = 0;

pub fn run() {
    // Capture the boot context as idle task 0.
    let boot_cr3 = paging::read_cr3();
    unsafe { BOOT_CR3 = boot_cr3 };
    // Reset all endpoint rendezvous state: a previous round may have left a
    // stale queued message/sender/receiver, which would corrupt this round.
    ipc_block::reset_eps();
    unsafe {
        for i in 0..MAX_TASKS {
            if !TASKS[i].is_null() {
                task_mut(i).queued_send_ep = NO_EP;
                task_mut(i).queued_recv_ep = NO_EP;
                task_mut(i).call_server = -1;
            }
        }
    }
    unsafe {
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
    #[cfg(target_arch = "x86_64")]
    unsafe { asm!("mov {}, rsp", out(reg) boot_rsp, options(nostack, preserves_flags)) };
    #[cfg(target_arch = "aarch64")]
    unsafe { asm!("mov {}, sp", out(reg) boot_rsp, options(nostack, preserves_flags)) };
    #[cfg(target_arch = "riscv64")]
    unsafe { asm!("mv {}, sp", out(reg) boot_rsp, options(nostack, preserves_flags)) };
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
                for _ in 0..64 { unsafe { arch_spin_hint() } }
                continue;
            }
            // Persistent system: idle services waiting for IRQs/notifications or a
            // timer wake are NOT a deadlock — they are a live, idle desktop. Idle
            // the core until the next interrupt (device IRQ, timer tick) so they can
            // run again, and never tear them down. A genuine stalled sender (kind 1,
            // no matching receiver ever) is still a deadlock and is reported.
            if is_persistent() && !has_sender {
                no_progress_spins = 0;
                unsafe { arch_idle_irq() };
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
            for _ in 0..512 { unsafe { arch_spin_hint() } }
            continue;
        }
        // If every runnable task is MCS budget-blocked, calling schedule() would just
        // bounce to idle and spin. Instead wait one timer tick so sc_tick replenishes
        // a budget (hlt returns on the next interrupt), then retry.
        if !any_pickable() {
            unsafe { arch_idle_irq() };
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
    let c = core & (MAX_CORES - 1);
    if tid != 0 && tid < MAX_TASKS && task(tid).cr3 != 0 { crate::object::vspace_switch_in(task(tid).cr3, c); }
    CUR_BY_CORE[c].0 = tid;
    gdt::set_rsp0_for(core, kstack_top);
}
pub unsafe fn ap_enter(cr3: u64, pcid: u16, entry: u64, user_rsp: u64, start_arg: u64) -> ! { paging::load_cr3_pcid(cr3, pcid); user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
pub fn run_task_on_core(core: usize, tid: usize) {
    AP_READY[core & (MAX_CORES - 1)].0.store(true, Ordering::Relaxed);
    let (cr3, pcid, entry, user_rsp, kstack_top, start_arg) = { let n = task(tid); (n.cr3, n.pcid, n.entry, n.user_rsp, n.kstack_top, n.start_arg) };
    unsafe {
        let c = core & (MAX_CORES - 1);
        if cr3 != 0 { crate::object::vspace_switch_in(cr3, c); }
        CUR_BY_CORE[c].0 = tid;
        gdt::set_rsp0_for(core, kstack_top);
        paging::load_cr3_pcid(cr3, pcid);
    }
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
        for _ in 0..1024 { unsafe { arch_spin_hint() } }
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
            for _ in 0..8192 { unsafe { arch_spin_hint() } }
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
            for _ in 0..8192 { unsafe { arch_spin_hint() } }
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
    // Caps to the destroyed object may also live in CNode object tables.
    unsafe {
        let len = crate::object::object_count();
        for i in 0..len {
            if let Some(t) = crate::object::cnode_table_at(i) {
                n += t.revoke_object(id);
            }
        }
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
