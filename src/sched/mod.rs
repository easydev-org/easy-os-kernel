//! Scheduler and thread management (seL4 task model).
#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crate::sync::SyncCell;

use crate::cap::{Cap, CapTable, ObjKind};
use crate::paging;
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
    #[cfg(target_arch = "riscv64")] { core::arch::asm!("csrsi sstatus, 2", "wfi", options(nomem, nostack)); }
}

/// Soft sanity bound only (tids are `usize`; the task table grows on demand
/// like seL4's TCB object table, bounded by memory/CSpace, not a fixed array).
/// Hard memory-safety bound on the task table while `Task` still lives in a
/// separate table from the TCB object (seL4 has no fixed table: a thread *is*
/// its TCB carved from untyped). Kept as an explicit upper bound for the
/// PMM-backed `Task` allocations; audit 4.5 model convergence target.
pub const TASK_TABLE_HARD_LIMIT: usize = 65536;

pub const ST_UNUSED: u8 = 0;
pub const ST_RUNNABLE: u8 = 1;
pub const ST_BLOCKED: u8 = 2;
pub const ST_DEAD: u8 = 3;
pub const ST_FAULTED: u8 = 4;
pub const ST_SUSPENDED: u8 = 5;
/// seL4 ThreadState_Inactive: stopped (fault with no handler, Call without grant rights).
pub const ST_INACTIVE: u8 = 6;
/// seL4 ThreadState_Restart: thread must restart at its fault/restart PC on the
/// next schedule. In this kernel synchrounous returns shortcut it, but fault
/// replies use it explicitly so the scheduler re-enqueues the thread.
pub const ST_RESTART: u8 = 7;
/// seL4 ThreadState_RunningVM: the thread is executing a guest. Not runnable
/// in the normal sense (it is already running); an async notification resumes
/// it via `VMCheckBoundNotification` and returns the NOTIF VMEnter result.
pub const ST_RUNNING_VM: u8 = 8;

/// True when a thread state is schedulable (seL4 isRunnable/isSchedulable).
#[inline]
pub fn is_runnable_state(s: u8) -> bool { s == ST_RUNNABLE || s == ST_RESTART }

/// Blocking kind stored in Task::blk_kind.
pub const BLK_NONE: u8 = 0;
pub const BLK_SEND: u8 = 1;
pub const BLK_RECV: u8 = 2;
pub const BLK_REPLY: u8 = 3;
pub const BLK_NOTIFY: u8 = 4;
/// A thread waiting in an endpoint send queue because it faulted (fault IPC Call).

#[cfg(target_arch = "x86_64")]
pub const FPU_BYTES: usize = 1024;
#[cfg(target_arch = "aarch64")]
pub const FPU_BYTES: usize = 528;
#[cfg(target_arch = "riscv64")]
pub const FPU_BYTES: usize = 264;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FpuArea(pub [u8; FPU_BYTES]);

impl FpuArea {
    pub const fn init_state() -> Self {
        #[cfg(not(target_arch = "x86_64"))]
        { FpuArea([0u8; FPU_BYTES]) }
        #[cfg(target_arch = "x86_64")]
        {
            let mut b = [0u8; 1024];
            b[0] = 0x7f; b[1] = 0x03; // FCW = 0x037f (default: extended precision, round-nearest)
            // FXSAVE abridged FTW: 0x00 = all x87 registers empty (a non-zero
            // bit marks a *non-empty* tag; 0xffff would make every x87 push
            // overflow the stack -> #IS -> QNaN results for fadd/fdiv/fld).
            b[4] = 0x00; b[5] = 0x00;
            b[24] = 0x80; b[25] = 0x1f; // MXCSR = 0x1f80
            b[512] = 0x07;              // XSTATE_BV = x87|SSE|AVX
            FpuArea(b)
        }
    }
}

/// Architectural-default FPU state used when a thread has no TCB backing.
pub static INIT_FPU: FpuArea = FpuArea::init_state();

#[repr(C, align(64))]
pub struct Task {
    pub state: u8,
    pub cr3: u64,
    pub pcid: u16,
    pub ipcbuf_phys: u64,
    pub ipcbuf_va: u64,
    pub entry: u64,
    pub user_rsp: u64,
    pub fpu_disabled: bool,
    pub caps: CapTable,
    pub cspace: u64,
    /// Cached CapTable pointer for `cspace` (fast_lookup_cap hot path).
    pub cnode_tbl: *mut crate::cap::CapTable,
    /// seL4 CSpace root capability (CNode cap with guard/radix).
    pub root_cap: Cap,
    /// IPC buffer frame cap + VA.
    pub ipcbuf_cap: Cap,
    pub fault_cap: Cap,
    pub timeout_cap: Cap,
    /// Bound notification object id (0 = none).
    pub bound_ntfn: u64,
    /// TCB object id bound to this task (0 = none).
    pub tcb_obj: u64,
    /// VCPU object id bound to this task (seL4 VCPU_SetTCB).
    pub vcpu_obj: u64,
    /// Saved user register context (arch TrapFrame layout).
    pub regs: [u64; crate::arch::TRAP_WORDS],
    pub regs_valid: bool,
    pub tls_base: u64,
    pub shared_vspace: bool,
    // blocking
    pub blk_kind: u8,
    pub blk_obj: u64,
    pub blk_badge: u64,
    pub blk_can_grant: bool,
    pub blk_can_grant_reply: bool,
    pub blk_is_call: bool,
    pub last_badge: u64,
    /// Caller blocked on reply: the Reply object id linking back to it.
    pub pending_reply_obj: u64,
    /// Reply object this thread was holding before it made its current Call
    /// (nested Call chain, restored when the callee replies).
    pub saved_reply_obj: u64,
    pub fault: crate::object::FaultInfo,
    pub lookup_fault: crate::error::LookupFault,
    pub faulting: bool,
    pub pref_cpu: u8,
    pub prio: u8,
    pub domain: u8,
    pub mcp: u8,
    /// SchedContext object id (0 = passive). The SC's budget/period/refill
    /// state lives in the SC object; `sc_ptr` caches its ScState address so a
    /// donation moves ownership by pointer swap (seL4 `tcbSchedContext` /
    /// `scTcb`), not by copying fields.
    pub sc_obj: u64,
    pub sc_ptr: *mut crate::object::ScState,
    pub sc_donated_from: i32,
    /// seL4 scYieldFrom target (task tid, -1 = none).
    pub sc_yield_from: i32,
    /// seL4 `tcbYieldTo`: the SchedContext id this caller is yielding to
    /// (0 = none); cleared when the target SC is switched in
    /// (`schedContext_completeYieldTo`).
    pub tcb_yield_to: u64,
    pub ticks_run: u64,
    pub queued_send_ep: u64,
    pub queued_recv_ep: u64,
    pub ep_prev: u32,
    pub ep_next: u32,
    pub ep_side: u8,
    /// seL4 tcbSchedPrev/tcbSchedNext/tcbQueued: intrusive ready-queue links.
    pub sched_prev: u32,
    pub sched_next: u32,
    pub sched_queued: bool,
    /// seL4 `tcbInReleaseQueue` + release-queue links (sorted by rTime).
    pub rel_prev: u32,
    pub rel_next: u32,
    pub rel_queued: bool,
    // seL4 tcb_t fields: the thread struct is the TCB object's in-memory state.
    pub tid: i32,
    pub name: [u8; 16],
    pub ept: u64,
    /// Arch extra GP context register: x86_64 GS_BASE, aarch64 TPIDRRO_EL0.
    /// Placed in the tail padding before the 64-byte-aligned FPU area so the
    /// offsets of all hot scheduler fields stay unchanged.
    pub extra_gp: u64,
    pub fpu: FpuArea,
    pub flags: u64,
}

impl Task {
    /// Bind a SchedContext object (0 clears) and refresh the cached pointer.
    #[inline(always)]
    pub fn set_sc(&mut self, sc_id: u64) {
        self.sc_obj = sc_id;
        self.sc_ptr = if sc_id == 0 { core::ptr::null_mut() }
                      else { crate::object::sc_state_ptr(sc_id) };
    }
    /// SC period (0 = round-robin, or no SC).
    #[inline(always)]
    pub fn sc_period(&self) -> u64 {
        if self.sc_ptr.is_null() { 0 } else { unsafe { (*self.sc_ptr).period } }
    }
    /// Remaining budget of the SC's current head refill (0 if none).
    #[inline(always)]
    pub fn sc_remaining(&self) -> u64 {
        crate::object::sc_head_remaining(self.sc_ptr)
    }
}

pub const NO_EP: i32 = -1;

impl Task {
    pub const fn new() -> Self {
        Task {
            state: ST_UNUSED,
            cr3: 0, pcid: 0, ipcbuf_phys: 0, ipcbuf_va: 0,
            entry: 0, user_rsp: 0, fpu_disabled: false,
            caps: CapTable::new(), cspace: 0, cnode_tbl: core::ptr::null_mut(),
            root_cap: crate::cap::EMPTY_CAP,
            ipcbuf_cap: crate::cap::EMPTY_CAP,
            fault_cap: crate::cap::EMPTY_CAP,
            timeout_cap: crate::cap::EMPTY_CAP,
            bound_ntfn: 0, tcb_obj: 0, vcpu_obj: 0,
            regs: [0u64; crate::arch::TRAP_WORDS], regs_valid: false, tls_base: 0,
            shared_vspace: false,
            blk_kind: BLK_NONE, blk_obj: 0, blk_badge: 0, blk_can_grant: false,
            blk_can_grant_reply: false, blk_is_call: false,
            last_badge: 0,
            pending_reply_obj: 0, saved_reply_obj: 0,
            fault: crate::object::FaultInfo::null(),
            lookup_fault: crate::error::LookupFault::none(),
            faulting: false,
            pref_cpu: 0, prio: 128, domain: 0, mcp: 255,
            sc_obj: 0, sc_ptr: core::ptr::null_mut(), sc_donated_from: -1,
            sc_yield_from: -1, tcb_yield_to: 0, ticks_run: 0,
            queued_send_ep: 0, queued_recv_ep: 0,
            ep_prev: 0, ep_next: 0, ep_side: 0,
            sched_prev: 0, sched_next: 0, sched_queued: false,
            rel_prev: 0, rel_next: 0, rel_queued: false,
            tid: -1, name: [0u8; 16], ept: 0, extra_gp: 0, fpu: FpuArea::init_state(), flags: 0,
        }
    }
}

static TASKS_VEC: SyncCell<Option<alloc::vec::Vec<*mut Task>>> = SyncCell::new(None);

/// The growable task table (index = tid). Grows on demand.
/// A raw (ptr,len) mirror is kept in atomics so the hot `task()` lookup does
/// not re-check the Option / unwrap / Vec header on every access.
static TASKS_PTR: AtomicU64 = AtomicU64::new(0);
static TASKS_LEN: AtomicUsize = AtomicUsize::new(0);

fn sync_task_cache(v: &alloc::vec::Vec<*mut Task>) {
    TASKS_PTR.store(v.as_ptr() as u64, Ordering::Relaxed);
    TASKS_LEN.store(v.len(), Ordering::Relaxed);
}

fn tasks_vec() -> &'static mut alloc::vec::Vec<*mut Task> {
    unsafe {
        if (*TASKS_VEC.get()).is_none() {
            let mut v = alloc::vec::Vec::new();
            v.push(core::ptr::null_mut()); // tid 0 = idle/root context
            *TASKS_VEC.get() = Some(v);
        }
        let v = (*TASKS_VEC.get()).as_mut().unwrap();
        if TASKS_PTR.load(Ordering::Relaxed) != v.as_ptr() as u64
            || TASKS_LEN.load(Ordering::Relaxed) != v.len() {
            sync_task_cache(v);
        }
        v
    }
}

/// Number of task slots currently allocated (tid < task_count()).
#[inline(always)]
pub fn task_count() -> usize {
    let n = TASKS_LEN.load(Ordering::Relaxed);
    if n != 0 { n } else { tasks_vec().len() }
}
#[inline(always)]
pub fn valid_tid(tid: usize) -> bool { tid != 0 && tid < task_count() }
static CURRENT: SyncCell<usize> = SyncCell::new(0);

pub const MAX_PCID: u16 = 4094;
static PCID_NEXT: AtomicU16 = AtomicU16::new(1);

pub fn alloc_pcid() -> u16 { pcid_alloc() }
fn pcid_alloc() -> u16 {
    if !crate::cpu::PCID_ENABLED.load(Ordering::Relaxed) { return 0; }
    let mut p = PCID_NEXT.load(Ordering::Relaxed);
    loop {
        if p >= MAX_PCID { return 0; }
        match PCID_NEXT.compare_exchange_weak(p, p + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return p,
            Err(cur) => p = cur,
        }
    }
}

/// Static thread state for tid 0 (the idle/root context) and the shared
/// read-only empty slot. Every real thread's `tcb_t` lives in its TCB
/// object's own untyped memory (`bind_task_to_tcb_state`); no scheduler
/// slot allocates a standalone Task from the PMM.
static TASK0: SyncCell<Task> = SyncCell::new(Task::new());
static EMPTY_TASK: SyncCell<Task> = SyncCell::new(Task::new());

/// Return the `tcb_t` for `i`. TCB-bound threads use the TCB object's memory;
/// tid 0 uses the static idle Task; a detached/never-bound slot maps to the
/// shared empty Task (read-only by contract; writers bind a TCB first).
#[inline(always)]
fn ensure_task(i: usize) -> *mut Task {
    let len = TASKS_LEN.load(Ordering::Relaxed);
    if len != 0 {
        if i < len {
            let ptr = TASKS_PTR.load(Ordering::Relaxed) as *const *mut Task;
            let p = unsafe { *ptr.add(i) };
            if !p.is_null() { return p; }
        }
        return EMPTY_TASK.get();
    }
    if i == 0 { return TASK0.get(); }
    if i >= TASK_TABLE_HARD_LIMIT { return EMPTY_TASK.get(); }
    unsafe {
        let tasks = tasks_vec();
        if i < tasks.len() && !tasks[i].is_null() { return tasks[i]; }
        EMPTY_TASK.get()
    }
}

pub const MAX_CORES: usize = 8;
#[repr(C, align(64))]
pub struct Pad64<T>(pub T);
/// Per-core hot scheduler state on one cache line: current tid, cached user
/// vspace (root, cr3 value, tlb gen) and FPU ownership/CR0.TS. Reads/writes on
/// the owning core happen with interrupts disabled, so plain atomics avoid
/// locked RMW and multiple cache-line touches per syscall return.
#[repr(C, align(64))]
pub struct CoreSched {
    pub cur_tid: AtomicUsize,
    pub cr3_root: AtomicU64,
    /// seL4 `x64KSCurrentUserCR3`: the CR3 value (root | PCID | NOFLUSH) the
    /// core's hardware CR3 holds while running user mode. Plain store/load on
    /// the owning core (no locked RMW); read by the return path so the CR3
    /// switch is one inline `mov %rsp, %cr3` in the asm restore stub.
    pub cur_cr3: AtomicU64,
    pub fpu_owner: AtomicUsize,
    pub fpu_ts: AtomicBool,
    /// Cached hardware user FS_BASE / GS_BASE (seL4 x86KSCurrentFSBase/
    /// GSBase): kept on the same cache line as the rest of the switch state
    /// so fastpath_restore touches one line instead of three arrays.
    pub fs_base: AtomicU64,
    pub gs_base: AtomicU64,
}
static CORE: [CoreSched; MAX_CORES] = [const {
    CoreSched {
        cur_tid: AtomicUsize::new(0),
        cr3_root: AtomicU64::new(0),
        cur_cr3: AtomicU64::new(0),
        fpu_owner: AtomicUsize::new(0),
        fpu_ts: AtomicBool::new(false),
        fs_base: AtomicU64::new(0),
        gs_base: AtomicU64::new(0),
    }
}; MAX_CORES];
static FPU_RELEASE_REQ: [Pad64<AtomicBool>; MAX_CORES] = [const { Pad64(AtomicBool::new(false)) }; MAX_CORES];

/// Service a pending remote FPU release request on this core (called from the
/// TLB-shootdown IPI handler).
pub fn service_fpu_release() {
    #[cfg(target_arch = "x86_64")]
    {
        let c = crate::smp::this_cpu() & (MAX_CORES - 1);
        if FPU_RELEASE_REQ[c].0.swap(false, Ordering::AcqRel) {
            switch_local_fpu_owner(0);
        }
    }
}

pub const MAX_DOMAINS: usize = 16;
/// Number of domain schedule entries (seL4 `CONFIG_NUM_DOMAIN_SCHEDULES`); the
/// last entry must remain the end marker (0).
pub const DOMAIN_SCHEDULE_LEN: usize = crate::abi::NUM_DOMAIN_SCHEDULES;
static SCHED_DOMAIN: [SyncCell<i16>; MAX_CORES] = [const { SyncCell::new(0) }; MAX_CORES];
/// Packed `(domain << 56) | duration` entries, seL4 `ksDomSchedule`.
static DOMAIN_SCHEDULE: SyncCell<[u64; DOMAIN_SCHEDULE_LEN]> = SyncCell::new([0; DOMAIN_SCHEDULE_LEN]);
static DOMAIN_SCHEDULE_IDX: [SyncCell<usize>; MAX_CORES] = [const { SyncCell::new(0) }; MAX_CORES];
static DOMAIN_SCHEDULE_START: SyncCell<usize> = SyncCell::new(0);
static DOMAIN_TIME: [SyncCell<u64>; MAX_CORES] = [const { SyncCell::new(crate::abi::DSCHED_MAX_DURATION) }; MAX_CORES];

/// seL4 boot.c: `ksDomSchedule[0] = dschedule_make(0, DSCHED_MAX_DURATION)`.
pub fn init_domain_schedule() {
    unsafe {
        (*DOMAIN_SCHEDULE.get())[0] = crate::abi::DSCHED_MAX_DURATION;
        *DOMAIN_SCHEDULE_START.get() = 0;
        for c in 0..MAX_CORES {
            *DOMAIN_SCHEDULE_IDX[c].get() = 0;
            *DOMAIN_TIME[c].get() = crate::abi::DSCHED_MAX_DURATION;
            *SCHED_DOMAIN[c].get() = 0;
        }
    }
}

#[inline]
pub fn dsched_make(domain: u64, duration: u64) -> u64 {
    ((domain & 0xff) << crate::abi::DSCHED_DOMAIN_SHIFT) | (duration & crate::abi::DSCHED_MAX_DURATION)
}
#[inline]
pub fn dsched_domain(entry: u64) -> u8 { (entry >> crate::abi::DSCHED_DOMAIN_SHIFT) as u8 }
#[inline]
pub fn dsched_duration(entry: u64) -> u64 { entry & crate::abi::DSCHED_MAX_DURATION }
#[inline]
pub fn dsched_is_end_marker(entry: u64) -> bool { entry == 0 }

/// Read a schedule entry (for validation in `decode_domain_invocation`).
pub fn domain_schedule_entry(index: usize) -> Option<u64> {
    if index >= DOMAIN_SCHEDULE_LEN { return None; }
    let _l = crate::sync::SCHED.lock();
    unsafe { Some((*DOMAIN_SCHEDULE.get())[index]) }
}
pub fn domain_schedule_start() -> usize {
    unsafe { *DOMAIN_SCHEDULE_START.get() }
}
pub fn domain_schedule_configure(index: usize, domain: u8, duration: u64) {
    let _l = crate::sync::SCHED.lock();
    unsafe {
        (*DOMAIN_SCHEDULE.get())[index] = dsched_make(domain as u64, duration);
    }
}
/// seL4 `invokeDomainScheduleSetStart`: end the current schedule and force an
/// immediate switch to the new starting index on the next domain tick.
pub fn domain_schedule_set_start(index: usize) {
    // Lock SCHED: domain_tick/next_domain_locked read these fields on other
    // cores, and seL4 invokeDomainScheduleSetStart forces a reschedule.
    let _l = crate::sync::SCHED.lock();
    unsafe {
        *DOMAIN_SCHEDULE_START.get() = index;
        for c in 0..MAX_CORES {
            *DOMAIN_TIME[c].get() = 0;
            // seL4: ksDomScheduleIdx = domScheduleLength - 2, so the next
            // `nextDomain` increment lands on the end marker and wraps to start.
            *DOMAIN_SCHEDULE_IDX[c].get() = DOMAIN_SCHEDULE_LEN - 2;
        }
    }
    request_resched();
}

static AP_READY: [Pad64<core::sync::atomic::AtomicBool>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
];

static SCHED_ACTIVE: AtomicBool = AtomicBool::new(false);
static PERSISTENT: AtomicBool = AtomicBool::new(false);
pub fn set_persistent() { PERSISTENT.store(true, Ordering::Relaxed); }
pub fn is_persistent() -> bool { PERSISTENT.load(Ordering::Relaxed) }

#[inline]
fn xsave_on() -> bool {
    #[cfg(target_arch = "x86_64")]
    { crate::cpu::XSAVE_ENABLED.load(Ordering::Relaxed) }
    #[cfg(not(target_arch = "x86_64"))]
    { false }
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(r#"
.section .text
.global fpu_save_ctx
fpu_save_ctx:
    stp q0,  q1,  [x0, #0]
    stp q2,  q3,  [x0, #32]
    stp q4,  q5,  [x0, #64]
    stp q6,  q7,  [x0, #96]
    stp q8,  q9,  [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]
    stp q18, q19, [x0, #288]
    stp q20, q21, [x0, #320]
    stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]
    stp q26, q27, [x0, #416]
    stp q28, q29, [x0, #448]
    stp q30, q31, [x0, #480]
    mrs x9, fpsr
    mrs x10, fpcr
    str x9, [x0, #512]
    str x10, [x0, #520]
    ret
"#);
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(r#"
.section .text
.global fpu_save_ctx
fpu_save_ctx:
    fsd f0,   0(a0)
    fsd f1,   8(a0)
    fsd f2,  16(a0)
    fsd f3,  24(a0)
    fsd f4,  32(a0)
    fsd f5,  40(a0)
    fsd f6,  48(a0)
    fsd f7,  56(a0)
    fsd f8,  64(a0)
    fsd f9,  72(a0)
    fsd f10, 80(a0)
    fsd f11, 88(a0)
    fsd f12, 96(a0)
    fsd f13,104(a0)
    fsd f14,112(a0)
    fsd f15,120(a0)
    fsd f16,128(a0)
    fsd f17,136(a0)
    fsd f18,144(a0)
    fsd f19,152(a0)
    fsd f20,160(a0)
    fsd f21,168(a0)
    fsd f22,176(a0)
    fsd f23,184(a0)
    fsd f24,192(a0)
    fsd f25,200(a0)
    fsd f26,208(a0)
    fsd f27,216(a0)
    fsd f28,224(a0)
    fsd f29,232(a0)
    fsd f30,240(a0)
    fsd f31,248(a0)
    frcsr t0
    sd t0, 256(a0)
    ret
"#);

/// Initialise the per-CPU kernel stack state used on user traps. seL4 has one
/// kernel stack per CPU (`kernel_stack_alloc[CONFIG_MAX_NUM_NODES]`), not one
/// per task: trap entry switches to this static stack, user context lives in
/// the TCB, and `return_to_user` restores the scheduled TCB's frame.
pub fn init_kernel_stack(core: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        let top = if core == 0 { crate::gdt::kernel_stack_top() }
                  else { crate::smp::ap_stack_top_pub(core) };
        crate::gdt::set_rsp0_for(core, top);
        unsafe { *(crate::smp::gs_rsp_addr(core) as *mut u64) = top; }
    }
    #[cfg(target_arch = "riscv64")]
    {
        let top = crate::arch::riscv64::entry::kernel_stack_top(core);
        crate::arch::riscv64::entry::set_kernel_sp(top);
    }
    #[cfg(target_arch = "aarch64")]
    {
        // No per-CPU stack register is needed: enter_user_frame_fpu resets SP_EL1
        // to this core's static stack top on every user entry.
        let _ = crate::arch::aarch64::entry::kernel_stack_top(core);
    }
}

/// Save the current hardware user FPU state into `dst` (called on user trap
/// entry before a possible switch).
#[inline]
pub(crate) unsafe fn save_fpu_state(dst: *mut u8) {
    #[cfg(target_arch = "x86_64")]
    {
        if crate::cpu::XSAVE_ENABLED.load(Ordering::Relaxed) {
            core::arch::asm!("xsave64 [{}]", in(reg) dst, in("eax") -1i32, in("edx") -1i32, options(nostack));
        } else {
            core::arch::asm!("fxsave64 [{}]", in(reg) dst, options(nostack));
        }
    }
    #[cfg(target_arch = "aarch64")]
    { extern "C" { fn fpu_save_ctx(ptr: *mut u8); } fpu_save_ctx(dst); }
    #[cfg(target_arch = "riscv64")]
    { extern "C" { fn fpu_save_ctx(ptr: *mut u8); } fpu_save_ctx(dst); }
}

/// seL4 `switchLocalFpuOwner`: save the old owner's live FPU state, load the
/// new owner's saved state, or disable the FPU (CR0.TS) when there is none so
/// the next user FPU instruction traps to `lazy_fpu_restore`.
pub fn switch_local_fpu_owner(new_owner: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        let c = crate::smp::this_cpu() & (MAX_CORES - 1);
        let old = CORE[c].fpu_owner.load(Ordering::Relaxed);
        CORE[c].fpu_owner.store(new_owner, Ordering::Relaxed);
        if old == new_owner {
            if !CORE[c].fpu_ts.load(Ordering::Relaxed) { return; }
            CORE[c].fpu_ts.store(false, Ordering::Relaxed);
            crate::arch::fpu_enable_hw();
            if new_owner != 0 && valid_tid(new_owner) && task_ref(new_owner).fpu_disabled {
                crate::arch::fpu_disable_hw();
                CORE[c].fpu_ts.store(true, Ordering::Relaxed);
            }
            return;
        }
        crate::arch::fpu_enable_hw();
        CORE[c].fpu_ts.store(false, Ordering::Relaxed);
        // The FPU area is a field of the Task itself (seL4 tcbArch.tcbContext
        // .fpuState); save/load it in place via the Task pointer, without an
        // object-table lookup or a by-value copy of the 1 KiB area.
        if old != 0 && valid_tid(old) {
            let ot = task_fast(old);
            if !ot.fpu_disabled {
                unsafe { save_fpu_state(&ot.fpu as *const FpuArea as *mut u8); }
            }
        }
        if new_owner != 0 && valid_tid(new_owner) {
            let nt = task_fast(new_owner);
            if nt.fpu_disabled {
                crate::arch::fpu_disable_hw();
                CORE[c].fpu_ts.store(true, Ordering::Relaxed);
            } else {
                let xsave = crate::cpu::XSAVE_ENABLED.load(Ordering::Relaxed) as u64;
                unsafe { load_fpu_state(&nt.fpu as *const FpuArea as *const u8, xsave); }
            }
        } else {
            crate::arch::fpu_disable_hw();
            CORE[c].fpu_ts.store(true, Ordering::Relaxed);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = new_owner; }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn load_fpu_state(src: *const u8, xsave: u64) {
    if xsave != 0 {
        core::arch::asm!("xrstor64 [{}]", in(reg) src, in("eax") -1i32, in("edx") -1i32, options(nostack));
    } else {
        core::arch::asm!("fxrstor64 [{}]", in(reg) src, options(nostack));
    }
}

/// seL4 `lazyFPURestore`: called when a thread is activated (switch-in) and
/// on #NM from user mode. Disable the FPU if the thread has fpuDisabled, keep
/// the current owner's live state, or switch ownership to this thread.
pub fn lazy_fpu_restore(tid: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        if !valid_tid(tid) { return; }
        let t = task_ref(tid);
        let c = crate::smp::this_cpu() & (MAX_CORES - 1);
        if t.fpu_disabled {
            // Track CR0.TS per core so repeated switches to fpuDisabled
            // threads do not rewrite CR0 (seL4 disableFpu is idempotent).
            // seL4 lazyFPURestore: disableFpu() only sets CR0.TS; it keeps
            // ksCurFPUOwner unchanged so the previous owner's live state is
            // reused (no xsave/xrstor) when it runs again.
            if !CORE[c].fpu_ts.load(Ordering::Relaxed) {
                crate::arch::fpu_disable_hw();
                CORE[c].fpu_ts.store(true, Ordering::Relaxed);
            }
        } else {
            let owner = CORE[c].fpu_owner.load(Ordering::Relaxed);
            if owner == tid {
                if CORE[c].fpu_ts.load(Ordering::Relaxed) {
                    CORE[c].fpu_ts.store(false, Ordering::Relaxed);
                    crate::arch::fpu_enable_hw();
                }
            } else {
                if CORE[c].fpu_ts.load(Ordering::Relaxed) {
                    CORE[c].fpu_ts.store(false, Ordering::Relaxed);
                    crate::arch::fpu_enable_hw();
                }
                switch_local_fpu_owner(tid);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = tid; }
}

/// Write the current core's hardware FS_BASE and update its cache (x86 only;
/// other arches load the TLS base directly in enter_user_frame_fpu).
pub fn set_user_fs_base(v: u64) {
    #[cfg(target_arch = "x86_64")]
    {
        let c = crate::smp::this_cpu() & (MAX_CORES - 1);
        if CORE[c].fs_base.load(Ordering::Relaxed) != v {
            CORE[c].fs_base.store(v, Ordering::Relaxed);
            crate::arch::set_hw_tls_base(v);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    { crate::arch::set_hw_tls_base(v); }
}

/// seL4 `fpuRelease`: if `tid` currently owns the FPU on its core, save its
/// state and switch the owner away (used when fpuDisabled is set or a TCB is
/// destroyed/migrated).
pub fn fpu_release(tid: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        if !valid_tid(tid) { return; }
        let c = task_ref(tid).pref_cpu as usize;
        if c < MAX_CORES && CORE[c].fpu_owner.load(Ordering::Relaxed) == tid {
            if c == (crate::smp::this_cpu() & (MAX_CORES - 1)) {
                switch_local_fpu_owner(0);
            } else {
                // Remote core: request release on that core and wait for the
                // IPI handler to save+release its FPU owner (seL4
                // doRemoteswitchFpuOwner).
                FPU_RELEASE_REQ[c].0.store(true, Ordering::Release);
                crate::arch::send_tlb_shootdown(c);
                let mut spins = 0u32;
                while FPU_RELEASE_REQ[c].0.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                    spins += 1;
                    if spins > 40_000_000 { break; }
                }
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = tid; }
}

/// Save the interrupted user register frame + FPU state into the current
/// task's TCB before the scheduler may pick another task.
pub fn save_current_user_context(words: &[u64]) {
    let tid = cur();
    if tid == 0 || !valid_tid(tid) { return; }
    let n = words.len().min(crate::arch::TRAP_WORDS);
    let t = task_mut(tid);
    for i in 0..n { t.regs[i] = words[i]; }
    t.regs_valid = true;
    // seL4 arch_c_entry_hook: save the arch GP context registers that user
    // mode can modify directly (x86 FS/GS base with FSGSBASE, aarch64
    // TPIDR_EL0/TPIDRRO_EL0, riscv TP) into the current TCB context.
    crate::arch::save_user_gp_state(t);
    // Mirror the saved context into the authoritative TCB object. The TCB
    // object's state region IS the scheduler Task (bound directly), so this
    // only needs to run when the slot is detached from its TCB.
    if t.tcb_obj != 0 {
        let state = crate::object::tcb_state_ptr(t.tcb_obj).unwrap_or(0) as *const Task;
        if (t as *const Task) != state { crate::object::tcb_set_regs(t.tcb_obj, words); }
    }
    // FPU state is saved lazily when this thread loses FPU ownership
    // (`switch_local_fpu_owner`), matching seL4 lazyFPURestore.
}

/// Save the arch GP context registers for tid (used by the x86 syscall
/// entry, which bypasses `save_current_user_context`).
#[inline]
pub fn save_current_user_gp_state(tid: usize) {
    if tid == 0 || tid >= task_count() { return; }
    let t = task_mut_fast(tid);
    crate::arch::save_user_gp_state(t);
}

/// Same for a tid already range-checked by the caller (syscall entry).
#[inline(always)]
pub fn save_current_user_gp_state_checked(tid: usize) {
    let t = task_mut_fast(tid);
    crate::arch::save_user_gp_state(t);
}

/// Set the scheduler action to "choose a new thread" at the next syscall/trap
/// return point (seL4 rescheduleRequired).
pub(crate) fn request_resched() {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    RESCHED_REQ[c].store(true, Ordering::Release);
}

/// Restore the user context of the currently selected task and enter user
/// mode. Never returns: if no task is runnable it idles until one is.
pub fn return_to_user() -> ! {
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    return_to_user_core(core)
}

fn return_to_user_core(core: usize) -> ! {
    loop {
        let tid = CORE[core].cur_tid.load(Ordering::Relaxed);
        if tid != 0 {
            #[cfg(target_arch = "aarch64")]
            {
                // seL4 aarch64: a thread bound to a VCPU (VCPU_SetTCB) enters
                // its guest at EL1 on activation (Arch_switchToThread ->
                // vcpu_switch -> vcpu_restore + eret to EL1). There is no
                // SYS_VM_ENTER on aarch64. On a guest exit (EL2 trap) the
                // kernel classifies ESR_EL2/FAR_EL2 into a VMFault or
                // VCPUFault (seL4 handleVCPUFault -> armv_handleVCPUFault /
                // seL4_Fault_VCPUFault_new(HSR)) and delivers it to the
                // thread's fault endpoint (handleFault), then reschedules.
                let t = task_ref(tid);
                if t.vcpu_obj != 0 {
                    let h = match crate::object::vcpu_handle(t.vcpu_obj) {
                        Some(h) => h,
                        None => 0,
                    };
                    if h != 0 {
                        if let Some(_ec) = crate::vmm::run(h) {
                            // seL4: a data/instruction abort from the guest is
                            // a VMFault whose address is the IPA (FAR translated
                            // through stage-1), other exits are a VCPUFault
                            // carrying the HSR. Deliver via handleFault, then
                            // schedule + activateThread (seL4 handleVCPUFault).
                            let esr = crate::vmm::exit_qual(h).unwrap_or(0);
                            // seL4 handleVMFault: data abort (EC 0x24) uses
                            // getFAR(); instruction abort (EC 0x20) uses
                            // getRestartPC(thread) (the faulting guest PC).
                            // The VMFault address is the IPA (addressTranslateS1).
                            let far = crate::vmm::vm_fault_ipa(esr, crate::vmm::vcpu_far(h), crate::vmm::vcpu_pc(h));
                            let t = task_mut(tid);
                            t.fault = crate::vmm::exit_fault(esr, far);
                            t.lookup_fault = crate::error::LookupFault::none();
                            crate::syscall::handle_fault_pub(tid);
                            // seL4 handleVCPUFault: schedule(); activateThread().
                            // The thread's fault delivery blocks it on the
                            // handler's reply; pick the next runnable task.
                            if !is_runnable_state(task(tid).state) {
                                schedule();
                                reclaim_dead();
                                continue;
                            }
                        }
                    }
                }
            }
            let (cr3, tls_base, extra_gp, fpu_disabled, fptr) = {
                let t = task_ref(tid);
                (t.cr3, t.tls_base, t.extra_gp, t.fpu_disabled, t.regs.as_ptr())
            };
            #[cfg(target_arch = "x86_64")]
            {
                if cr3 != 0 {
                    // seL4 setVMRoot: makeCR3(vspace root, asid) and compare
                    // with the current user CR3; reload only when different.
                    // Fresh mappings need no flush (TLB has no entry for a
                    // previously non-present page); replace/unmap/protect
                    // paths already performed a synchronous shootdown.
                    // seL4 setVMRoot: compare the VSpace root already loaded
                    // on this core; only build makeCR3 + reload on a change.
                    // No hardware CR3 read (serialising) on the common path.
                    if CORE[core].cr3_root.load(Ordering::Relaxed) != cr3 {
                        let cr3v = crate::paging::cr3_value(cr3, task_ref(tid).pcid);
                        CORE[core].cur_cr3.store(cr3v, Ordering::Relaxed);
                        unsafe { crate::paging::load_cr3_value(cr3v); }
                        crate::object::vspace_tlb_bitmap_set(cr3, core);
                        CORE[core].cr3_root.store(cr3, Ordering::Relaxed);
                    }
                }
                if fpu_disabled {
                    // seL4 lazyFPURestore fpuDisabled branch: only ensure
                    // CR0.TS is set; keep the previous FPU owner (its live
                    // state stays in the registers).
                    if !CORE[core].fpu_ts.load(Ordering::Relaxed) {
                        crate::arch::fpu_disable_hw();
                        CORE[core].fpu_ts.store(true, Ordering::Relaxed);
                    }
                } else {
                    lazy_fpu_restore(tid);
                }
                if CORE[core].fs_base.load(Ordering::Relaxed) != tls_base {
                    CORE[core].fs_base.store(tls_base, Ordering::Relaxed);
                    crate::arch::set_hw_tls_base(tls_base);
                }
                if CORE[core].gs_base.load(Ordering::Relaxed) != extra_gp {
                    CORE[core].gs_base.store(extra_gp, Ordering::Relaxed);
                    crate::arch::set_hw_extra_gp(extra_gp);
                }

                let ksp = if core == 0 {
                    crate::gdt::kernel_stack_top()
                } else {
                    crate::smp::ap_stack_top_pub(core)
                };
                crate::smp::set_gs_regs_ptr(core, fptr as u64);
                // seL4 restore_user_context fast path: a frame saved by the
                // x86_64 `syscall` stub (error == -1) returns with `sysretq`,
                // which restores RIP/RFLAGS/RSP in one instruction instead of
                // building and consuming a 5-word iretq frame. Only safe when
                // the saved RIP is canonical, TF is clear and the frame uses
                // the standard user CS/SS selectors.
                // CS/SS are never user-writable (not in FRAME_REGS), so the
                // selectors written by syscall_entry stay standard; error == -1
                // uniquely marks a syscall entry (int-0x80 stores error == 0).
                let sysret_ok = unsafe {
                    *fptr.add(16) == u64::MAX
                        && (*fptr.add(19) & (1 << 8)) == 0
                        && {
                            let rip = *fptr.add(17);
                            (((rip as i64) << 16) >> 16) as u64 == rip
                        }
                };
                // seL4 c_exit_hook (benchmark_track_exit) before returning.
                crate::benchmark::exit_hook();
                if sysret_ok {
                    unsafe { user::enter_user_frame_sysret(fptr, ksp) }
                } else {
                    unsafe { user::enter_user_frame_regs(cr3, fptr, ksp) }
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let ksp = crate::arch::aarch64::entry::kernel_stack_top(crate::smp::this_cpu());
                crate::arch::set_hw_tls_base(tls_base);
                crate::arch::set_hw_extra_gp(extra_gp);
                // seL4 setVMRoot: only rewrite TTBR0 (and flush the TLB) when
                // the address space actually changes. Same-VSpace IPC pairs
                // keep the root loaded, so the common syscall return does no
                // TLB invalidation at all.
                if cr3 != 0 && CORE[core].cr3_root.load(Ordering::Relaxed) != cr3 {
                    unsafe { crate::arch::aarch64::paging::load_cr3(cr3); }
                    CORE[core].cr3_root.store(cr3, Ordering::Relaxed);
                    crate::object::vspace_tlb_bitmap_set(cr3, core);
                }
                let fpu = if fpu_disabled { FpuArea::init_state() } else { let tcb = task_ref(tid).tcb_obj; if tcb != 0 { crate::object::tcb_fpu(tcb) } else { FpuArea::init_state() } };
                crate::benchmark::exit_hook();
                unsafe { user::enter_user_frame_fpu(cr3, task_ref(tid).regs.as_ptr(), fpu.0.as_ptr(), ksp) }
            }
            #[cfg(target_arch = "riscv64")]
            {
                let ksp = crate::arch::riscv64::entry::kernel_stack_top(crate::smp::this_cpu());
                crate::arch::set_hw_tls_base(tls_base);
                // seL4 setVMRoot: reload satp (and sfence.vma) only when the
                // address space changed.
                if cr3 != 0 && CORE[core].cr3_root.load(Ordering::Relaxed) != cr3 {
                    unsafe { crate::arch::riscv64::paging::load_cr3(cr3); }
                    CORE[core].cr3_root.store(cr3, Ordering::Relaxed);
                    crate::object::vspace_tlb_bitmap_set(cr3, core);
                }
                let fpu = if fpu_disabled { FpuArea::init_state() } else { let tcb = task_ref(tid).tcb_obj; if tcb != 0 { crate::object::tcb_fpu(tcb) } else { FpuArea::init_state() } };
                crate::benchmark::exit_hook();
                unsafe { user::enter_user_frame_fpu(cr3, task_ref(tid).regs.as_ptr(), fpu.0.as_ptr(), ksp) }
            }
        }
        // No runnable task: service interrupts in kernel idle mode.
        schedule();
        if cur() != 0 && valid_tid(cur()) { continue; }
        unsafe { arch_idle_irq(); }
    }
}

/// Common exit of every user-mode trap: choose the next task (seL4
/// `schedule(); activateThread();`) and return to user mode through the
/// selected task's TCB frame. Mirrors seL4's `SchedulerAction_ResumeCurrentThread`
/// fast path: keep the current thread unless a reschedule was requested or it
/// is no longer runnable.
pub fn finish_user_trap() -> ! {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    if SCHED_ACTIVE.load(Ordering::Relaxed) {
        let tid = CORE[c].cur_tid.load(Ordering::Relaxed);
        let need = RESCHED_REQ[c].load(Ordering::Acquire)
            || tid == 0 || !valid_tid(tid) || !is_runnable_state(task(tid).state);
        if need {
            schedule();
            reclaim_dead();
        }
    }
    return_to_user_core(c);
}

fn cur() -> usize {
    let me = crate::smp::this_cpu();
    CORE[me & (MAX_CORES - 1)].cur_tid.load(Ordering::Relaxed)
}

pub fn cur_tid() -> usize { cur() }

/// Reset the per-core cached user FS/GS bases (boot / AP init).
#[inline]
pub fn reset_user_base_cache(core: usize) {
    let c = core & (MAX_CORES - 1);
    CORE[c].fs_base.store(0, Ordering::Relaxed);
    CORE[c].gs_base.store(0, Ordering::Relaxed);
}

pub fn pref_cpu_of(tid: usize) -> u8 {
    if !valid_tid(tid) { return 0xff; }
    task(tid).pref_cpu
}

pub fn set_pref_cpu(tid: usize, cpu: u8) {
    if !valid_tid(tid) { return; }
    let old = task(tid).pref_cpu;
    if old != 0xFF {
        let oc = old as usize;
        let _l = crate::sync::sched_lock_core(oc);
        rq_remove_from_locked(oc, tid);
    }
    task_mut(tid).pref_cpu = cpu;
    if cpu != 0xFF && is_runnable_state(task(tid).state) {
        let nc = cpu as usize;
        let _l = crate::sync::sched_lock_core(nc);
        rq_push_locked(nc, tid);
    }
}



/// Extend the tid index to include slot `i` with a detached (null) pointer.
/// The caller binds the slot to a TCB object's in-memory tcb_t.
pub fn grow_task_index(i: usize) -> Option<()> {
    if i >= TASK_TABLE_HARD_LIMIT { return None; }
    unsafe {
        let tasks = tasks_vec();
        if i >= tasks.len() { tasks.resize(i + 1, core::ptr::null_mut()); sync_task_cache(tasks); }
    }
    Some(())
}

/// Point tid `tid` at the TCB object's in-memory thread state (the single
/// authoritative `tcb_t`), migrating any standalone scheduler slot contents
/// and returning the old slot's backing frame (if any) for release.
pub fn bind_task_to_tcb_state(tid: usize, tcb_id: u64) -> Option<u64> {
    if tid == 0 || tid >= TASK_TABLE_HARD_LIMIT { return None; }
    let state_ptr = crate::object::tcb_state_ptr(tcb_id)?;
    unsafe {
        let tasks = tasks_vec();
        if tid >= tasks.len() { tasks.resize(tid + 1, core::ptr::null_mut()); }
        sync_task_cache(tasks);
        // The scheduler slot points directly at the TCB object's in-memory
        // tcb_t. No standalone Task memory exists, so there is nothing to
        // migrate or release (an existing pointer is another TCB object's
        // state and is never freed here).
        tasks[tid] = state_ptr as *mut Task;
    }
    None
}

/// Detach tid `tid` from TCB-object memory (called when the TCB is destroyed);
/// the slot becomes free for reuse.
pub fn detach_task_slot(tid: usize) {
    if tid == 0 { return; }
    unsafe {
        let tasks = tasks_vec();
        if tid < tasks.len() {
            let p = tasks[tid];
            if !p.is_null() { tasks[tid] = core::ptr::null_mut(); sync_task_cache(tasks); }
        }
    }
}
#[inline(always)]
pub fn task_mut(i: usize) -> &'static mut Task { unsafe { &mut *ensure_task(i) } }
#[inline(always)]
pub fn task(i: usize) -> &'static Task {
    let len = TASKS_LEN.load(Ordering::Relaxed);
    if i < len {
        let ptr = TASKS_PTR.load(Ordering::Relaxed) as *const *mut Task;
        let p = unsafe { *ptr.add(i) };
        if !p.is_null() { return unsafe { &*p }; }
        return unsafe { &*EMPTY_TASK.get() };
    }
    if len != 0 { return unsafe { &*EMPTY_TASK.get() }; }
    unsafe {
        let tasks = tasks_vec();
        if i >= tasks.len() || tasks[i].is_null() { return &*EMPTY_TASK.get(); }
        &*tasks[i]
    }
}

#[inline(always)]
pub fn task_ref(i: usize) -> &'static Task { task(i) }

/// Task pointer for an already-validated tid (`valid_tid(i)` true). Skips the
/// length/null checks of `task()`: the task table is only grown before a tid is
/// issued and every live tid maps to a TCB object's in-memory `Task`.
#[inline(always)]
pub fn task_fast(i: usize) -> &'static Task {
    unsafe {
        let ptr = TASKS_PTR.load(Ordering::Relaxed) as *const *mut Task;
        &**ptr.add(i)
    }
}
#[inline(always)]
pub fn task_mut_fast(i: usize) -> &'static mut Task {
    unsafe {
        let ptr = TASKS_PTR.load(Ordering::Relaxed) as *const *mut Task;
        &mut **ptr.add(i)
    }
}

/// Snapshot of the task-table base pointer for the duration of one fastpath
/// (the table is only grown under the scheduler lock; the fastpath holds the
/// core lock and never grows it). Passing this around avoids re-loading the
/// atomic `TASKS_PTR` on every task lookup in the hot path.
#[inline(always)]
pub fn tasks_base() -> *const *mut Task {
    TASKS_PTR.load(Ordering::Relaxed) as *const *mut Task
}
#[inline(always)]
pub unsafe fn task_at(base: *const *mut Task, i: usize) -> &'static Task {
    &**base.add(i)
}
#[inline(always)]
pub unsafe fn task_mut_at(base: *const *mut Task, i: usize) -> &'static mut Task {
    &mut **base.add(i)
}

/// Mirror the scheduler's IPC blocking/call state into the bound TCB object
/// (the TCB object is authoritative; Task is the scheduler cache).
pub fn sync_blk_to_tcb(tid: usize) {
    if tid == 0 || tid >= task_count() { return; }
    let t = task(tid);
    if t.tcb_obj == 0 { return; }
    // The bound TCB's in-memory state IS this Task, so the sync is already
    // done in place. Only detached copies need mirroring.
    let state = crate::object::tcb_state_ptr(t.tcb_obj).unwrap_or(0) as *const Task;
    if (t as *const Task) == state { return; }
    crate::object::tcb_sync_thread(t.tcb_obj, t.state, t.fault, t.lookup_fault,
        (t.blk_kind, t.blk_obj, t.blk_badge, t.blk_can_grant, t.blk_can_grant_reply,
         t.blk_is_call, t.pending_reply_obj, t.saved_reply_obj, t.last_badge,
         t.faulting));
}

/// TCB embedded-slot authoritative capability getters: return the cap stored
/// in the bound TCB object's embedded CNode slot, or the task cache copy when
/// no TCB is bound.
/// Update a task's CSpace root id and its cached CapTable pointer.
#[inline]
pub fn set_task_cspace_meta(tid: usize, cnode_id: u64) {
    if !valid_tid(tid) { return; }
    let t = task_mut(tid);
    t.cspace = cnode_id;
    t.cnode_tbl = crate::object::cnode_table(cnode_id)
        .map(|tbl| tbl as *mut crate::cap::CapTable)
        .unwrap_or(core::ptr::null_mut());
}

#[inline]
pub fn task_root_cap(i: usize) -> Cap {
    let t = task(i);
    if t.tcb_obj != 0 { let c = crate::object::tcb_slot(t.tcb_obj, crate::cap::TCB_CTABLE); if !c.is_null() { return c; } }
    t.root_cap
}
#[inline]
pub fn task_ipcbuf_cap(i: usize) -> Cap {
    let t = task(i);
    if t.tcb_obj != 0 { let c = crate::object::tcb_slot(t.tcb_obj, crate::cap::TCB_BUFFER); if !c.is_null() { return c; } }
    t.ipcbuf_cap
}
#[inline]
pub fn task_fault_cap(i: usize) -> Cap {
    let t = task(i);
    if t.tcb_obj != 0 { let c = crate::object::tcb_slot(t.tcb_obj, crate::cap::TCB_FAULT_HANDLER); if !c.is_null() { return c; } }
    t.fault_cap
}
#[inline]
pub fn task_timeout_cap(i: usize) -> Cap {
    let t = task(i);
    if t.tcb_obj != 0 { let c = crate::object::tcb_slot(t.tcb_obj, crate::cap::TCB_TIMEOUT_HANDLER); if !c.is_null() { return c; } }
    t.timeout_cap
}

pub fn task_caps(i: usize) -> &'static CapTable {
    let t = task(i);
    if t.cspace != 0 {
        if let Some(c) = crate::object::cnode_table(t.cspace) { return c; }
    }
    &t.caps
}
pub fn cs_slot(i: usize, raw: u64) -> Option<usize> {
    let root = task_caps(i);
    let n = root.capacity();
    if (raw as usize) < n { Some(raw as usize) } else { None }
}
pub fn task_caps_mut(i: usize) -> &'static mut CapTable {
    let t = task_mut(i);
    if t.cspace != 0 {
        if let Some(c) = crate::object::cnode_table(t.cspace) { return c; }
    }
    &mut t.caps
}

pub fn suspend_task(tid: usize) -> bool {
    if !valid_tid(tid) { return false; }
    let p = task(tid).pref_cpu as usize;
    if p < MAX_CORES && p != crate::smp::this_cpu() && is_runnable_state(task(tid).state) {
        let _ = remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    match t.state {
        ST_UNUSED | ST_DEAD => return false,
        _ => {}
    }
    ipc::cancel_ipc_locked(tid);
    // seL4 suspend(): cancel any pending yield-to on the target.
    if t.sc_yield_from >= 0 {
        let y = t.sc_yield_from as usize;
        t.sc_yield_from = -1;
        if y < task_count() { task_mut(y).sc_yield_from = -1; }
    }
    rq_remove_locked(tid);
    t.state = ST_SUSPENDED;
    true
}

pub fn wake_task(tid: usize) {
    if !valid_tid(tid) { return; }
    let _l = crate::sync::sched_lock();
    wake(tid);
}

// ---- Per-CPU ready queues (seL4 ksReadyQueues + L1/L2 bitmaps) ----
// Mirrors include/kernel/thread.h and src/object/tcb.c: one intrusive
// doubly-linked list per (core, domain, priority), plus a two-level bitmap
// per (core, domain) so isHighestPrio()/getHighestPrio() are O(1) word ops.
// A tid is encoded as (tid + 1) in the links (0 = NULL).
pub const NUM_PRIORITIES: usize = 256;
const L1_WORDS: usize = NUM_PRIORITIES / 64; // 4
const L2_WORDS: usize = NUM_PRIORITIES / 64; // 4 per L1 word

#[derive(Clone, Copy)]
pub struct RqHead { head: u32, tail: u32 }
impl RqHead { pub const fn new() -> Self { RqHead { head: 0, tail: 0 } } }

static RQ_HEADS: SyncCell<[[[RqHead; NUM_PRIORITIES]; MAX_DOMAINS]; MAX_CORES]> =
    SyncCell::new([[[RqHead::new(); NUM_PRIORITIES]; MAX_DOMAINS]; MAX_CORES]);
static RQ_L1: SyncCell<[[u64; MAX_DOMAINS]; MAX_CORES]> =
    SyncCell::new([[0u64; MAX_DOMAINS]; MAX_CORES]);
/// L2 bitmap per (core, domain, inverted L1 index) -- seL4
/// ksReadyQueuesL2Bitmap[dom][l1index_inverted]. Inverted so the highest
/// priority's word sits next to the L1 word in cache (same trick as seL4).
static RQ_L2: SyncCell<[[[u64; L2_WORDS]; MAX_DOMAINS]; MAX_CORES]> =
    SyncCell::new([[[0u64; L2_WORDS]; MAX_DOMAINS]; MAX_CORES]);
/// Number of queued threads per core (for cheap emptiness checks).
static RQ_COUNT: [Pad64<core::sync::atomic::AtomicUsize>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
];

#[inline]
fn rq_enc(tid: usize) -> u32 { (tid + 1) as u32 }
#[inline]
fn rq_dec(v: u32) -> Option<usize> { if v == 0 { None } else { Some((v - 1) as usize) } }
#[inline]
fn l1_index(prio: usize) -> usize { prio >> 6 }
#[inline]
fn l2_index(prio: usize) -> usize { L2_WORDS - 1 - (prio >> 6) }
#[inline]
fn l1_bit(prio: usize) -> u64 { 1u64 << (prio >> 6) }
#[inline]
fn l2_bit(prio: usize) -> u64 { 1u64 << (prio & 63) }

#[inline]
fn rq_add_to_bitmap(core: usize, dom: usize, prio: usize) {
    unsafe {
        let l1 = &mut (*RQ_L1.get())[core][dom];
        *l1 |= l1_bit(prio);
        (*RQ_L2.get())[core][dom][l2_index(prio)] |= l2_bit(prio);
    }
}
#[inline]
fn rq_remove_from_bitmap(core: usize, dom: usize, prio: usize) {
    unsafe {
        let l2 = &mut (*RQ_L2.get())[core][dom][l2_index(prio)];
        *l2 &= !l2_bit(prio);
        if *l2 == 0 {
            (*RQ_L1.get())[core][dom] &= !l1_bit(prio);
        }
    }
}
/// seL4 `getHighestPrio(dom)`: highest-priority ready queue in `dom` on core.
#[inline(always)]
pub(crate) fn rq_highest_prio(core: usize, dom: usize) -> usize {
    unsafe {
        let l1 = (*RQ_L1.get())[core][dom];
        if l1 == 0 { return 0; }
        let li = 63 - l1.leading_zeros() as usize;
        let l2 = (*RQ_L2.get())[core][dom][L2_WORDS - 1 - li];
        let bi = 63 - l2.leading_zeros() as usize;
        (li << 6) | bi
    }
}
/// seL4 `isHighestPrio(dom, prio)`.
#[inline(always)]
pub(crate) fn rq_is_highest_prio(core: usize, dom: usize, prio: u8) -> bool {
    unsafe {
        let l1 = (*RQ_L1.get())[core][dom];
        l1 == 0 || prio as usize >= rq_highest_prio(core, dom)
    }
}

/// seL4 `tcbSchedEnqueue` (prepend to the head of the ready queue).
pub(crate) fn rq_push_locked(core: usize, tid: usize) {
    if !valid_tid(tid) { return; }
    let c = core & (MAX_CORES - 1);
    let t = task_mut(tid);
    if t.sched_queued { return; }
    let dom = (t.domain as usize).min(MAX_DOMAINS - 1);
    let prio = (t.prio as usize).min(NUM_PRIORITIES - 1);
    t.sched_prev = 0;
    t.sched_next = 0;
    t.sched_queued = true;
    unsafe {
        let q = &mut (*RQ_HEADS.get())[c][dom][prio];
        if q.head == 0 {
            rq_add_to_bitmap(c, dom, prio);
            q.head = rq_enc(tid);
            q.tail = rq_enc(tid);
        } else {
            let old = q.head;
            q.head = rq_enc(tid);
            if let Some(o) = rq_dec(old) { task_mut(o).sched_prev = rq_enc(tid); }
            task_mut(tid).sched_next = old;
        }
    }
    RQ_COUNT[c].0.fetch_add(1, Ordering::Relaxed);
    if c != (crate::smp::this_cpu() & (MAX_CORES - 1)) {
        #[cfg(target_arch = "x86_64")]
        crate::arch::x86_64::smp::send_resched_ipi(c);
        #[cfg(target_arch = "aarch64")]
        crate::arch::aarch64::smp::send_resched_ipi(c);
        #[cfg(target_arch = "riscv64")]
        crate::arch::riscv64::smp::send_resched_ipi(c);
    }
}

/// seL4 `tcbSchedAppend` (append to the tail of the ready queue).
pub(crate) fn rq_append_locked(core: usize, tid: usize) {
    if !valid_tid(tid) { return; }
    let c = core & (MAX_CORES - 1);
    let t = task_mut(tid);
    if t.sched_queued { return; }
    let dom = (t.domain as usize).min(MAX_DOMAINS - 1);
    let prio = (t.prio as usize).min(NUM_PRIORITIES - 1);
    t.sched_prev = 0;
    t.sched_next = 0;
    t.sched_queued = true;
    unsafe {
        let q = &mut (*RQ_HEADS.get())[c][dom][prio];
        if q.head == 0 {
            rq_add_to_bitmap(c, dom, prio);
            q.head = rq_enc(tid);
            q.tail = rq_enc(tid);
        } else {
            let old = q.tail;
            q.tail = rq_enc(tid);
            if let Some(o) = rq_dec(old) { task_mut(o).sched_next = rq_enc(tid); }
            task_mut(tid).sched_prev = old;
        }
    }
    RQ_COUNT[c].0.fetch_add(1, Ordering::Relaxed);
    if c != (crate::smp::this_cpu() & (MAX_CORES - 1)) {
        #[cfg(target_arch = "x86_64")]
        crate::arch::x86_64::smp::send_resched_ipi(c);
        #[cfg(target_arch = "aarch64")]
        crate::arch::aarch64::smp::send_resched_ipi(c);
        #[cfg(target_arch = "riscv64")]
        crate::arch::riscv64::smp::send_resched_ipi(c);
    }
}

/// seL4 `tcbSchedDequeue` from a specific core (ready queue of tid's
/// domain/prio on that core).
pub(crate) fn rq_remove_from_core_locked(core: usize, tid: usize) {
    if !valid_tid(tid) { return; }
    let c = core & (MAX_CORES - 1);
    let t = task_ref(tid);
    if !t.sched_queued { return; }
    let dom = (t.domain as usize).min(MAX_DOMAINS - 1);
    let prio = (t.prio as usize).min(NUM_PRIORITIES - 1);
    let prev = t.sched_prev;
    let next = t.sched_next;
    unsafe {
        let q = &mut (*RQ_HEADS.get())[c][dom][prio];
        if prev != 0 {
            if let Some(p) = rq_dec(prev) { task_mut(p).sched_next = next; }
        } else { q.head = next; }
        if next != 0 {
            if let Some(n) = rq_dec(next) { task_mut(n).sched_prev = prev; }
        } else { q.tail = prev; }
        if q.head == 0 { rq_remove_from_bitmap(c, dom, prio); }
    }
    let tm = task_mut(tid);
    tm.sched_prev = 0;
    tm.sched_next = 0;
    tm.sched_queued = false;
    RQ_COUNT[c].0.fetch_sub(1, Ordering::Relaxed);
}

/// seL4 `ksReleaseQueue` (per core): a doubly-linked list of postponed
/// TCBs sorted by `refill_head(sc)->rTime` (tcb.c tcbReleaseEnqueue /
/// tcbReleaseDequeue / find_time_after). Threads in this queue are RUNNABLE
/// but not in a ready queue; `awaken()` moves the ready ones back.
static REL_HEAD: [core::sync::atomic::AtomicU32; MAX_CORES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_CORES];
static REL_TAIL: [core::sync::atomic::AtomicU32; MAX_CORES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_CORES];

/// Ready time (head refill rTime) of a queued TCB; u64::MAX when no SC.
#[inline]
fn rel_ready_time(tid: usize) -> u64 {
    let t = task_ref(tid);
    if t.sc_obj == 0 { return u64::MAX; }
    crate::object::sc_refill_head(t.sc_obj).map(|h| h.0).unwrap_or(u64::MAX)
}

/// seL4 `tcbReleaseEnqueue`: insert `tid` into its affinity core's release
/// queue in sorted rTime order; sets `tcbInReleaseQueue`.
pub(crate) fn rel_enqueue(tid: usize) { rel_enqueue_locked(tid) }
pub(crate) fn rel_enqueue_locked(tid: usize) {
    if !valid_tid(tid) { return; }
    let p = task(tid).pref_cpu as usize;
    let c = if p < MAX_CORES { p } else { crate::smp::this_cpu() & (MAX_CORES - 1) };
    if task_ref(tid).sched_queued { rq_remove_locked(tid); }
    if task_ref(tid).rel_queued { return; }
    let new_t = rel_ready_time(tid);
    let head = REL_HEAD[c].load(Ordering::Relaxed);
    let tail = REL_TAIL[c].load(Ordering::Relaxed);
    let tm = task_mut(tid);
    tm.rel_prev = 0;
    tm.rel_next = 0;
    tm.rel_queued = true;
    if head == 0 {
        REL_HEAD[c].store(rq_enc(tid), Ordering::Relaxed);
        REL_TAIL[c].store(rq_enc(tid), Ordering::Relaxed);
        return;
    }
    // Insert before the first node whose ready time is > new_t (sorted).
    let mut cur = head;
    let mut insert_before = 0u32;
    while let Some(n) = rq_dec(cur) {
        if rel_ready_time(n) > new_t { insert_before = cur; break; }
        let nx = task(n).rel_next;
        if nx == 0 { break; }
        cur = nx;
    }
    if insert_before == 0 {
        // append after tail
        task_mut(tid).rel_prev = tail;
        if let Some(tn) = rq_dec(tail) { task_mut(tn).rel_next = rq_enc(tid); }
        REL_TAIL[c].store(rq_enc(tid), Ordering::Relaxed);
    } else {
        let before = rq_dec(insert_before).unwrap();
        let prev = task(before).rel_prev;
        task_mut(tid).rel_prev = prev;
        task_mut(tid).rel_next = insert_before;
        task_mut(before).rel_prev = rq_enc(tid);
        if prev == 0 {
            REL_HEAD[c].store(rq_enc(tid), Ordering::Relaxed);
        } else if let Some(pn) = rq_dec(prev) {
            task_mut(pn).rel_next = rq_enc(tid);
        }
    }
}

/// seL4 `tcbReleaseRemove`: unlink `tid` from its core's release queue.
pub(crate) fn rel_remove_locked(tid: usize) {
    if !valid_tid(tid) || !task_ref(tid).rel_queued { return; }
    let p = task(tid).pref_cpu as usize;
    let c = if p < MAX_CORES { p } else { crate::smp::this_cpu() & (MAX_CORES - 1) };
    let prev = task_ref(tid).rel_prev;
    let next = task_ref(tid).rel_next;
    if prev != 0 {
        if let Some(pn) = rq_dec(prev) { task_mut(pn).rel_next = next; }
    } else { REL_HEAD[c].store(next, Ordering::Relaxed); }
    if next != 0 {
        if let Some(nn) = rq_dec(next) { task_mut(nn).rel_prev = prev; }
    } else { REL_TAIL[c].store(prev, Ordering::Relaxed); }
    let tm = task_mut(tid);
    tm.rel_prev = 0;
    tm.rel_next = 0;
    tm.rel_queued = false;
}

/// seL4 `release_q_non_empty_and_ready`: head of the release queue is ready
/// (head.rTime <= ksCurTime).
pub(crate) unsafe fn REL_HEAD_GET(core: usize) -> u32 { REL_HEAD[core & (MAX_CORES - 1)].load(Ordering::Relaxed) }
pub(crate) fn rq_dec_u32(v: u32) -> Option<usize> { if v == 0 { None } else { Some((v - 1) as usize) } }

pub(crate) fn rel_head_ready_locked(core: usize, now: u64) -> bool {
    let head = REL_HEAD[core & (MAX_CORES - 1)].load(Ordering::Relaxed);
    match rq_dec(head) {
        Some(h) => rel_ready_time(h) <= now,
        None => false,
    }
}

/// seL4 `setNextInterrupt`: next interrupt = min(ksCurTime + cur_sc.head.rAmount,
/// release queue head rTime) (single-domain kernel: no domain time).
pub(crate) fn next_interrupt_locked(core: usize, now: u64) -> u64 {
    let c = core & (MAX_CORES - 1);
    let mut next = u64::MAX;
    let cur = CORE[c].cur_tid.load(Ordering::Relaxed);
    if cur != 0 && valid_tid(cur) {
        let t = task_ref(cur);
        if t.sc_obj != 0 {
            if let Some((_, amt)) = crate::object::sc_refill_head(t.sc_obj) {
                if amt != 0 { next = now.saturating_add(amt); }
            }
        }
    }
    let head = REL_HEAD[c].load(Ordering::Relaxed);
    if let Some(h) = rq_dec(head) {
        let rt = rel_ready_time(h);
        if rt < next { next = rt; }
    }
    // easyos extension P1-2: an armed notification timer may be earlier than
    // the current SC's budget / release-queue head.
    if let Some(dt) = crate::extension::timer_notify::next_deadline() {
        let nd = now.saturating_add(dt);
        if nd < next { next = nd; }
    }
    // The domain schedule is still driven by the periodic 100 Hz tick (the
    // domain duration values are configured in 100 Hz ticks); do not fold
    // ksDomainTime into the counter-based deadline.
    next
}

/// seL4 `tcbSchedDequeue`: dequeue `tid` from its affinity core's ready queue
/// (seL4 uses tcb->tcbAffinity to locate the queue, not a scan).
#[inline]
fn rq_remove_locked(tid: usize) {
    if !valid_tid(tid) { return; }
    let t = task_ref(tid);
    if !t.sched_queued { return; }
    let p = t.pref_cpu as usize;
    let c = if p < MAX_CORES { p } else { crate::smp::this_cpu() & (MAX_CORES - 1) };
    rq_remove_from_core_locked(c, tid);
}
fn rq_remove_from_locked(core: usize, tid: usize) {
    rq_remove_from_core_locked(core, tid);
}

fn rq_has_runnable_locked(core: usize) -> bool {
    let c = core & (MAX_CORES - 1);
    unsafe { (*RQ_L1.get())[c][*SCHED_DOMAIN[c].get() as usize & (MAX_DOMAINS - 1)] != 0 }
}

/// seL4 `chooseThread` pick: highest-priority ready thread in the active
/// domain on this core. Sporadic threads whose refill is not ready are
/// skipped (they stay queued; seL4 keeps them in the release queue).
fn rq_pop_locked(core: usize) -> usize {
    let c = core & (MAX_CORES - 1);
    let dom = unsafe {
        let d = *SCHED_DOMAIN[c].get();
        if d < 0 { 0 } else { (d as usize).min(MAX_DOMAINS - 1) }
    };
    let now = crate::clock::now();
    // Work on a local copy of the L1 bitmap so skipping a postponed priority
    // never clears the authoritative bitmap.
    let mut l1 = unsafe { (*RQ_L1.get())[c][dom] };
    while l1 != 0 {
        let li = 63 - l1.leading_zeros() as usize;
        let l2 = unsafe { (*RQ_L2.get())[c][dom][L2_WORDS - 1 - li] };
        if l2 == 0 {
            l1 &= !(1u64 << li);
            continue;
        }
        let bi = 63 - l2.leading_zeros() as usize;
        let prio = (li << 6) | bi;
        let head = unsafe { (*RQ_HEADS.get())[c][dom][prio].head };
        let mut cur = head;
        let mut pick = 0usize;
        while let Some(q) = rq_dec(cur) {
            if q >= task_count() {
                rq_remove_from_core_locked(c, q);
                cur = head;
                continue;
            }
            let qt = task_ref(q);
            if qt.state == ST_UNUSED || !is_runnable_state(qt.state) {
                rq_remove_from_core_locked(c, q);
                cur = head;
                continue;
            }
            // seL4 ready queue only holds schedulable threads (postponed ones
            // live in the release queue); skip any stray not-ready SC.
            if qt.sc_ptr.is_null() || qt.sc_period() == 0 || !sc_task_postponed(q, now) {
                pick = q;
                break;
            }
            cur = qt.sched_next;
        }
        if pick != 0 {
            rq_remove_from_core_locked(c, pick);
            if task(pick).state == ST_RESTART { task_mut(pick).state = ST_RUNNABLE; }
            return pick;
        }
        // Entire queue at this priority is postponed; try lower priorities.
        l1 &= !(1u64 << li);
    }
    0
}

pub(crate) fn rq_enqueue_locked(tid: usize) {
    // pref_cpu == 0xff means "invalid/any CPU" (seL4 affinity): reset to the
    // current core instead of indexing rq[255] (B31).
    let p = task(tid).pref_cpu;
    let cpu = if p as usize >= MAX_CORES { crate::smp::this_cpu() & (MAX_CORES - 1) } else { p as usize };
    rq_push_locked(cpu, tid);
}

/// seL4 `tcbSchedAppend` on the task's affinity core.
pub(crate) fn rq_append_enqueue_locked(tid: usize) {
    let p = task(tid).pref_cpu;
    let cpu = if p as usize >= MAX_CORES { crate::smp::this_cpu() & (MAX_CORES - 1) } else { p as usize };
    rq_append_locked(cpu, tid);
}

fn pick_next(from: usize) -> usize {
    let me = crate::smp::this_cpu() as u8;
    let next = rq_pop_locked(me as usize);
    if next != 0 { return next; }
    // No pickable thread in the active domain: keep the current runnable
    // thread running instead of idling the core (a configured domain schedule
    // may have no TCB in the active domain). A thread whose SC is postponed
    // must still yield so its budget/refill semantics are enforced.
    if from != 0 && valid_tid(from) && is_runnable_state(task(from).state)
        && !task_ref(from).rel_queued
        && !sc_task_postponed(from, crate::clock::now())
    {
        if task_ref(from).sched_queued { rq_remove_locked(from); }
        return from;
    }
    0
}

// ---- remote TCB stall ----
static STALL_REQ: [Pad64<core::sync::atomic::AtomicBool>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(false)) }, const { Pad64(core::sync::atomic::AtomicBool::new(false)) },
];
static STALL_ACK: [Pad64<core::sync::atomic::AtomicBool>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) }, const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) }, const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) }, const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
    const { Pad64(core::sync::atomic::AtomicBool::new(true)) }, const { Pad64(core::sync::atomic::AtomicBool::new(true)) },
];

pub fn service_stall_request(from_user: bool) -> bool {
    let me = crate::smp::this_cpu() & (MAX_CORES - 1);
    if !STALL_REQ[me].0.load(core::sync::atomic::Ordering::Acquire) { return false; }
    if !from_user { return false; }
    STALL_ACK[me].0.store(true, core::sync::atomic::Ordering::Release);
    STALL_REQ[me].0.store(false, core::sync::atomic::Ordering::Release);
    true
}

pub fn remote_stall(target_core: Option<usize>) -> bool {
    let me = crate::smp::this_cpu();
    if me == 0 && target_core == Some(0) { return true; }
    let mut targets: [usize; MAX_CORES] = [usize::MAX; MAX_CORES];
    let mut n = 0usize;
    match target_core {
        Some(c) => { if c != me && c < MAX_CORES { targets[0] = c; n = 1; } }
        None => {
            for c in 0..MAX_CORES {
                if c == me { continue; }
                let tid = CORE[c].cur_tid.load(Ordering::Relaxed);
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
        crate::arch::send_tlb_shootdown(c);
    }
    let mut ok = true;
    for k in 0..n {
        let c = targets[k];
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

static TLB_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static TLB_ACK: [Pad64<core::sync::atomic::AtomicU64>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];

pub fn tlb_shootdown_begin() -> u64 { TLB_EPOCH.load(core::sync::atomic::Ordering::Acquire) }
pub fn tlb_shootdown_ack(epoch: u64) {
    let me = crate::smp::this_cpu() & (MAX_CORES - 1);
    let a = &TLB_ACK[me].0;
    let mut cur = a.load(core::sync::atomic::Ordering::Relaxed);
    while cur < epoch {
        match a.compare_exchange(cur, epoch, core::sync::atomic::Ordering::Release, core::sync::atomic::Ordering::Relaxed) {
            Ok(_) => break,
            Err(v) => cur = v,
        }
    }
}

/// seL4 deleteASID for a VSpace about to be freed: flush TLB for this space on
/// every core that has it loaded and stall those cores so no core is still
/// executing user code / walking the page-table frames we are about to free
/// (A68/B12 SMP use-after-free).
pub fn stall_and_shootdown_vspace(root: u64) {
    if root == 0 { return; }
    let me = crate::smp::this_cpu() & (MAX_CORES - 1);
    let mask = live_vspace_mask(root, me);
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            let _ = remote_stall(Some(c));
        }
    }
    shootdown_vspace_sync(root, crate::object::vspace_pcid(root));
}

/// Cores that may have VSpace `root` loaded, minus `me` (seL4 `tlb_bitmap_get`).
/// The bitmap bit is set on switch-in (seL4 `tlb_bitmap_set`, plain OR) and
/// is not cleared on switch-out; stale bits are cleared by `invalidateLocalASID`
/// after a shootdown when the core is no longer running this VSpace.
fn live_vspace_mask(root: u64, me: usize) -> u32 {
    #[cfg(target_arch = "riscv64")]
    {
        // Sv39 roots have no spare metadata slot for a TLB bitmap: scan the
        // per-core cached VSpace root instead.
        let mut eff = 0u32;
        for c in 0..MAX_CORES {
            if c == me { continue; }
            if CORE[c].cr3_root.load(Ordering::Relaxed) == root { eff |= 1u32 << c; }
        }
        return eff;
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let bm = crate::object::vspace_tlbbitmap(root);
        let mut eff = 0u32;
        for c in 0..MAX_CORES {
            if c == me { continue; }
            if bm & (1u64 << c) == 0 { continue; }
            eff |= 1u32 << c;
        }
        eff
    }
}

pub fn shootdown_vspace_sync(root: u64, pcid: u16) {
    if root == 0 { return; }
    let me = crate::smp::this_cpu() & (MAX_CORES - 1);
    #[cfg(target_arch = "x86_64")]
    {
        // seL4 `invalidateLocalASID(vspace, asid)`:
        //   invalidateLocalPCID(INVPCID_TYPE_SINGLE, 0, asid)
        // i.e. INVPCID type 1 on the TARGET VSpace's PCID, independent of the
        // currently loaded CR3 (the mutating ring-3 server runs in its own
        // VSpace). Without INVPCID all VSpaces share PCID 0, so flush the
        // current CR3 if it is the target.
        // read_cr3() is the hardware paddr; `root` is the VSpace root pptr
        // (seL4 `pptr_to_paddr(vspace) != getCurrentUserVSpaceRoot()`).
        let cur = crate::arch::pa_to_va(crate::paging::read_cr3());
        if pcid != 0 && crate::cpu::INVPCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) {
            unsafe { crate::paging::invalidate_pcid(pcid) };
        } else if cur == root & !0xfff {
            crate::paging::flush_current_tlb();
        }
        // seL4 invalidateLocalASID: if this core is not currently running the
        // VSpace, drop its bitmap bit after the invalidate (the line is no
        // longer needed for this core).
        if cur != root & !0xfff {
            crate::object::vspace_tlb_bitmap_clear(root, me);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    if root == crate::arch::read_space() { crate::arch::tlb_flush_all(); }
    let mask = live_vspace_mask(root, me);
    if mask == 0 { return; }
    let epoch = TLB_EPOCH.fetch_add(1, core::sync::atomic::Ordering::AcqRel) + 1;
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            // seL4 `doRemoteInvalidateASID(vspace, asid, mask)` -> each core
            // runs `invalidateLocalPCID(INVPCID_TYPE_SINGLE, 0, asid)`.
            #[cfg(target_arch = "x86_64")]
            {
                if pcid != 0 && crate::cpu::INVPCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) {
                    crate::arch::x86_64::smp::send_tlb_shootdown_pcid(c, 1, pcid, 0);
                } else {
                    crate::arch::x86_64::smp::set_shootdown_arg(c, 0, 0, 0);
                    crate::arch::send_tlb_shootdown(c);
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            crate::arch::send_tlb_shootdown(c);
        }
    }
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            while TLB_ACK[c].0.load(core::sync::atomic::Ordering::Acquire) < epoch {
                core::hint::spin_loop();
            }
        }
    }
    // seL4 invalidateLocalASID: a core that is no longer running this VSpace
    // after the flush drops its bitmap bit (keeps the mask from growing stale).
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0
            && CORE[c].cr3_root.load(core::sync::atomic::Ordering::Relaxed) != root
        {
            crate::object::vspace_tlb_bitmap_clear(root, c);
        }
    }
}

/// Fastpath check: can the scheduler pick `tid` directly on `core` right now?
/// Equivalent to enqueuing `tid` and running `schedule()`/`pick_next` when no
/// other runnable, domain-matching, non-postponed thread on this core has a
/// priority >= `tid`'s, and no yield-to is pending. Caller holds the core lock.
#[inline(always)]
pub(crate) fn fastpath_can_pick(core: usize, tid: usize) -> bool {
    fastpath_can_pick_prio(core, tid, None)
}

/// `min_prio_guard`: when `Some(cur_prio)` and the candidate's priority is >=
/// `cur_prio`, skip the `isHighestPrio` bitmap check (seL4 `fastpath_call`:
/// `dest->tcbPriority < ksCurThread->tcbPriority && !isHighestPrio(...)`).
#[inline(always)]
pub(crate) fn fastpath_can_pick_prio(core: usize, tid: usize, cur_prio: Option<u8>) -> bool {
    if YIELD_TO_PENDING.load(Ordering::Relaxed) != 0 { return false; }
    if !valid_tid(tid) { return false; }
    fastpath_can_pick_prio_t(core, tid, task_fast(tid), cur_prio)
}

/// Same as `fastpath_can_pick_prio` with the candidate task already loaded
/// (avoids a second task-table lookup on the fastpath). `t` must be the task
/// for `tid`.
#[inline(always)]
pub(crate) fn fastpath_can_pick_prio_t(core: usize, tid: usize, t: &Task, cur_prio: Option<u8>) -> bool {
    let c = core & (MAX_CORES - 1);
    // Fast reject: a sporadic SC that is postponed cannot be switched to
    // directly; round-robin SCs (period == 0) are always ready (seL4
    // refill_ready / refill_sufficient short-circuit), so do not even read the
    // clock page in the common round-robin case.
    if !t.sc_ptr.is_null() && t.sc_period() != 0 {
        if sc_task_postponed(tid, crate::clock::now()) { return false; }
    }
    let dom = t.domain;
    let cur_dom = unsafe { *SCHED_DOMAIN[c].get() };
    if cur_dom >= 0 && dom as i16 != cur_dom { return false; }
    let my_prio = t.prio as u16;
    if let Some(cp) = cur_prio {
        if t.prio >= cp { return true; }
    }
    // seL4 isHighestPrio(dom, prio): O(1) bitmap test. The current thread is
    // about to block in this fastpath and is not in the ready queue, so only
    // other queued threads at prio >= my_prio block the direct switch.
    let dom_idx = (dom as usize).min(MAX_DOMAINS - 1);
    if !rq_is_highest_prio(c, dom_idx, t.prio) {
        // A queued thread at a higher (or equal) priority exists. Check
        // whether every such entry is a postponed sporadic thread; if not,
        // the direct switch is not allowed.
        let cur_tid = CORE[c].cur_tid.load(Ordering::Relaxed);
        let now = crate::clock::now();
        let hi = rq_highest_prio(c, dom_idx);
        if hi as u16 >= my_prio {
            unsafe {
                let q = &(*RQ_HEADS.get())[c][dom_idx][hi.min(NUM_PRIORITIES - 1)];
                let mut cur = q.head;
                let mut pickable = false;
                while let Some(x) = rq_dec(cur) {
                    let xt = task(x);
                    if x != tid && x != cur_tid && is_runnable_state(xt.state)
                        && !(!xt.sc_ptr.is_null() && xt.sc_period() != 0 && sc_task_postponed(x, now))
                    { pickable = true; break; }
                    cur = xt.sched_next;
                }
                if pickable { return false; }
            }
        }
    }
    true
}

/// seL4 `fastpath_restore` (x86 `switchToThread_fp` + `fastpath_restore`):
/// switch to `next`'s user context and return to ring 3 directly. Mirrors
/// seL4's inline switch: the CR3 write, the `lazyFPURestore` CR0.TS toggle and
/// the FS/GS base writes are all inline; only an actual FPU owner change calls
/// the out-of-line `switch_local_fpu_owner` (xsave/xrstor). Called from the
/// NORETURN fastpaths; `next` is already the current task on `core`.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn fastpath_restore(next: usize) -> ! {
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    let t = task_fast(next);
    let (cr3, pcid, tls_base, extra_gp, fpu_disabled, fptr) =
        (t.cr3, t.pcid, t.tls_base, t.extra_gp, t.fpu_disabled, t.regs.as_ptr());
    // seL4 switchToThread_fp: switch CR3 (with PCID/NOFLUSH) only when the
    // VSpace root differs; same-VSpace pairs never write CR3.
    if cr3 != 0 && CORE[core].cr3_root.load(Ordering::Relaxed) != cr3 {
        let cr3v = crate::paging::cr3_value(cr3, pcid);
        CORE[core].cur_cr3.store(cr3v, Ordering::Relaxed);
        unsafe { crate::paging::load_cr3_value(cr3v); }
        crate::object::vspace_tlb_bitmap_set(cr3, core);
        CORE[core].cr3_root.store(cr3, Ordering::Relaxed);
    }
    // seL4 lazyFPURestore: fpuDisabled -> disableFpu (stts) inline; current
    // owner -> enableFpu (clts) inline; otherwise switchLocalFpuOwner.
    let ts = CORE[core].fpu_ts.load(Ordering::Relaxed);
    if fpu_disabled {
        if !ts {
            crate::arch::fpu_disable_hw();
            CORE[core].fpu_ts.store(true, Ordering::Relaxed);
        }
    } else if CORE[core].fpu_owner.load(Ordering::Relaxed) == next {
        if ts {
            CORE[core].fpu_ts.store(false, Ordering::Relaxed);
            crate::arch::fpu_enable_hw();
        }
    } else {
        switch_local_fpu_owner(next);
    }
    // seL4 c_exit_hook (x86_load_fsgs_base): write only when the cached value
    // differs from the task's (seL4 CONFIG_FSGSBASE_INST writes unconditionally;
    // the cache skips the redundant wrfsbase/wrgsbase).
    if CORE[core].fs_base.load(Ordering::Relaxed) != tls_base {
        CORE[core].fs_base.store(tls_base, Ordering::Relaxed);
        crate::arch::set_hw_tls_base(tls_base);
    }
    if CORE[core].gs_base.load(Ordering::Relaxed) != extra_gp {
        CORE[core].gs_base.store(extra_gp, Ordering::Relaxed);
        crate::arch::set_hw_extra_gp(extra_gp);
    }
    let ksp = if core == 0 { crate::gdt::kernel_stack_top() } else { crate::smp::ap_stack_top_pub(core) };
    let slot = crate::smp::gs_regs_addr(core);
    // seL4 c_exit_hook (fastpath_call / reply_recv end at restore_user_context).
    crate::benchmark::exit_hook();
    unsafe { user::fastpath_restore_sysret(fptr, ksp, slot) }
}

/// Fastpath direct switch: activate `next` on `core` in place of `prev`
/// without the run-queue round trip (seL4 switchToThread_fp). Caller holds the
/// core lock and has verified `fastpath_can_pick(core, next)`.
#[inline(always)]
pub(crate) fn fastpath_switch_to(core: usize, prev: usize, next: usize) {
    let c = core & (MAX_CORES - 1);
    let nt = task_fast(next);
    let pt = if prev != 0 { Some(task_fast(prev)) } else { None };
    // seL4 switchToThread_fp invariant: the thread being switched to is not in
    // the ready queue (it was dequeued from the endpoint), and the switching-
    // away thread is blocking. A timer tick may have appended `prev` to the
    // ready queue just before this fastpath; dequeue both so neither is both
    // running and queued.
    if pt.map_or(false, |p| p.sched_queued) {
        rq_remove_locked(prev);
    }
    if nt.sched_queued {
        rq_remove_locked(next);
    }
    // seL4 switchToThread_fp: tlb_bitmap_set on switch-in only (never on
    // switch-out; the shootdown / ASID release path clears it once the TLB
    // is flushed). On x86_64 the CR3 write and the bitmap update happen
    // together in fastpath_restore (where the actual context switch is
    // performed); the other arches set the bitmap here.
    #[cfg(not(target_arch = "x86_64"))]
    {
        let pcr3 = pt.map_or(0, |p| p.cr3);
        let ncr3 = nt.cr3;
        if pcr3 != ncr3 && ncr3 != 0 {
            crate::object::vspace_tlb_bitmap_set(ncr3, c);
        }
    }
    #[cfg(target_arch = "x86_64")]
    let _ = (pt, nt, c);
    CORE[c].cur_tid.store(next, Ordering::Relaxed);
    RESCHED_REQ[c].store(false, Ordering::Release);
}

/// Pick the next runnable task on this CPU and update the current task /
/// address-space bookkeeping. Does NOT switch kernel stacks: the caller
/// returns to user mode via `return_to_user`, which restores the selected
/// task's TCB context on this CPU's static kernel stack.
pub fn schedule() {
    let me = crate::smp::this_cpu();
    let c = me & (MAX_CORES - 1);
    let _l = crate::sync::sched_lock();
    let prev = cur();
    // seL4 invariant: only schedulable threads are in the ready queue. A timer
    // tick may have appended `prev` before a slow-path syscall blocked it, so
    // dequeue a non-runnable current thread first.
    if prev != 0 && valid_tid(prev) && task_ref(prev).sched_queued
        && !is_runnable_state(task_ref(prev).state)
    {
        rq_remove_locked(prev);
    }
    // seL4 schedule(): SCHED_ENQUEUE_CURRENT_TCB only when the current thread
    // is schedulable (runnable, has an SC, and is not postponed in the release
    // queue). A sporadic thread whose refill is exhausted stays postponed
    // until awaken() re-enqueues it when its refill becomes ready.
    if prev != 0 && is_runnable_state(task(prev).state) && !task(prev).sched_queued
        && !task_ref(prev).rel_queued
    {
        let t = task_ref(prev);
        let postponed = !t.sc_ptr.is_null() && t.sc_period() != 0 && sc_task_postponed(prev, crate::clock::now());
        if !postponed {
            rq_enqueue_locked(prev);
        }
    }
    let next = pick_next(prev);
    // seL4 `switchSchedContext()`: when switching to a thread whose SC differs
    // from the current SC (or the current SC was released), commit ksConsumed
    // to the outgoing thread's SC (commitTime) before the switch. When
    // ksReprogram was set (timer IRQ / chargeBudget / postpone), commitTime
    // runs for the outgoing thread as well (seL4 thread.c switchSchedContext).
    {
        let now = crate::sched::mcs::cur_time().max(crate::clock::now());
        let sc_prev = if prev != 0 { task(prev).sc_obj } else { 0 };
        let sc_next = if next != 0 { task(next).sc_obj } else { 0 };
        let reprogram = crate::sched::mcs::take_reprogram();
        if prev != 0 && (prev == next && reprogram || next != prev && (sc_prev != sc_next || sc_prev == 0)) {
            crate::sched::mcs::commit_time_for(prev, now);
        }
        let _ = sc_prev;
        let _ = sc_next;
    }
    if next != prev {
        unsafe {
            let pcr3 = if prev != 0 { task(prev).cr3 } else { 0 };
            let ncr3 = if next != 0 { task(next).cr3 } else { 0 };
            let _ = pcr3;
            CORE[c].cur_tid.store(next, Ordering::Relaxed);
            if next != 0 {
                // seL4 activateThread: complete a pending yield-to when the
                // target is switched in.
                let yf = task(next).sc_yield_from;
                if yf >= 0 {
                    task_mut(next).sc_yield_from = -1;
                    if yf != 0 && yf as usize != next && valid_tid(yf as usize) && task(yf as usize).state == ST_BLOCKED {
                        let t = task_mut(yf as usize);
                        t.state = ST_RUNNABLE;
                        t.blk_kind = BLK_NONE;
                        rq_enqueue_locked(yf as usize);
                    }
                }
                // seL4 schedContext_completeYieldTo: a yielder whose tcbYieldTo
                // is the SC now being activated has its yield completed.
                if YIELD_TO_PENDING.load(Ordering::Relaxed) != 0 {
                    let next_sc = task(next).sc_obj;
                    for i in 1..task_count() {
                        if i == next { continue; }
                        let ty = task(i).tcb_yield_to;
                        if ty != 0 && ty == next_sc {
                            task_mut(i).tcb_yield_to = 0;
                            YIELD_TO_PENDING.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                }
                if ncr3 != 0 && ncr3 != pcr3 {
                    // seL4 setVMRoot: mark this core in the VSpace TLB bitmap
                    // (metadata in the root page, no object-table scan).
                    crate::object::vspace_tlb_bitmap_set(ncr3, c);
                }
            } else {
                let b = BOOT_CR3.load(Ordering::Relaxed);
                if b != 0 { crate::arch::load_kernel_cr3(b); }
                // Hardware CR3 no longer holds the cached user vspace.
                CORE[c].cr3_root.store(0, Ordering::Relaxed);
                CORE[c].cur_cr3.store(0, Ordering::Relaxed);
            }
        }
    }
    RESCHED_REQ[c].store(false, Ordering::Release);
    // seL4 schedule() epilogue: `switchSchedContext(); if (ksReprogram)
    // setNextInterrupt();` — program the one-shot timer for the selected
    // thread's budget / release-queue head.
    crate::sched::mcs::set_next_interrupt_locked();
}

/// seL4 `nextDomain`: advance to the next schedule entry (wrapping at the end
/// marker to `ksDomScheduleStart`) and load its domain/duration.
fn next_domain_locked(c: usize) -> bool {
    unsafe {
        let sched = &*DOMAIN_SCHEDULE.get();
        let mut idx = *DOMAIN_SCHEDULE_IDX[c].get() + 1;
        if idx >= DOMAIN_SCHEDULE_LEN || dsched_is_end_marker(sched[idx]) {
            idx = *DOMAIN_SCHEDULE_START.get();
        }
        *DOMAIN_SCHEDULE_IDX[c].get() = idx;
        let e = sched[idx];
        let d = dsched_domain(e) as i16;
        *DOMAIN_TIME[c].get() = dsched_duration(e);
        let changed = d != *SCHED_DOMAIN[c].get();
        *SCHED_DOMAIN[c].get() = d;
        changed
    }
}

/// Timer-tick domain accounting (seL4 MCS `timerTick`/`checkDomainTime`):
/// ksDomainTime counts down; when it reaches 0 the next schedule entry is
/// loaded and a reschedule is requested. Returns true when the current domain
/// changed (the caller should preempt/reschedule).
pub fn domain_tick() -> bool {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    let _l = crate::sync::SCHED.lock();
    unsafe {
        let t = &mut *DOMAIN_TIME[c].get();
        if *t > 1 {
            *t -= 1;
            return false;
        }
        *t = 0;
        next_domain_locked(c)
    }
}

pub fn set_domain_schedule(entries: &[u64]) -> bool {
    if entries.len() > DOMAIN_SCHEDULE_LEN { return false; }
    let _l = crate::sync::SCHED.lock();
    unsafe {
        let sched = &mut *DOMAIN_SCHEDULE.get();
        for e in sched.iter_mut() { *e = 0; }
        for (i, &e) in entries.iter().enumerate() { sched[i] = e; }
        *DOMAIN_SCHEDULE_START.get() = 0;
        for c in 0..MAX_CORES {
            *DOMAIN_SCHEDULE_IDX[c].get() = 0;
            *DOMAIN_TIME[c].get() = dsched_duration(sched[0]);
            *SCHED_DOMAIN[c].get() = dsched_domain(sched[0]) as i16;
        }
    }
    true
}

pub fn set_task_domain(tid: usize, domain: u8) -> bool {
    if !valid_tid(tid) || domain as usize >= MAX_DOMAINS { return false; }
    let _l = crate::sync::SCHED.lock();
    // seL4 setDomain: dequeue from the old domain's ready queue, update the
    // domain and re-enqueue if the thread is schedulable.
    let was_queued = task_ref(tid).sched_queued;
    if was_queued { rq_remove_locked(tid); }
    let tcb = task(tid).tcb_obj;
    if tcb != 0 { crate::object::tcb_set_domain(tcb, domain); }
    task_mut(tid).domain = domain;
    if is_runnable_state(task_ref(tid).state) {
        rq_enqueue_locked(tid);
        request_resched();
    }
    true
}
pub fn task_domain_of(tid: usize) -> u8 {
    if tid >= task_count() { return 0; }
    task(tid).domain
}

/// seL4 MCS `handleYield` (src/api/syscall.c:535):
///     updateTimestamp (via MCS_DO_IF_BUDGET)
///     consumed = sc->scConsumed + ksConsumed
///     head = *refill_head(sc)
///     chargeBudget(head.rAmount, /*canTimeoutFault=*/false)
///     sc->scConsumed = consumed
/// chargeBudget consumes the whole head refill and runs endTimeslice: a
/// sporadic SC is postponed into the release queue until its next refill; a
/// round-robin SC folds tail into head and is appended to its ready queue.
pub fn yield_budget(tid: usize) {
    if !valid_tid(tid) { return; }
    mcs::update_timestamp();
    let sc = task_ref(tid).sc_obj;
    if sc == 0 || !crate::object::sc_live(sc) { return; }
    let consumed_before = crate::object::sc_consumed(sc).saturating_add(mcs::take_consumed());
    let head = crate::object::sc_refill_head(sc).map(|h| h.1).unwrap_or(0);
    mcs::charge_budget(tid, head, false);
    // seL4: scConsumed = old scConsumed + ksConsumed (not + head.rAmount).
    let _ = crate::object::sc_take_consumed(sc);
    crate::object::sc_charge_consumed(sc, consumed_before);
}

pub fn preempt(from_user: bool) {
    if !SCHED_ACTIVE.load(Ordering::Relaxed) || !from_user { return; }
    let me = crate::smp::this_cpu();
    if me != 0 && !AP_READY[me & (MAX_CORES - 1)].0.load(Ordering::Relaxed) { return; }
    let _ = service_stall_request(true);
    // seL4 CONFIG_KERNEL_MCS: the timeslice end is owned by chargeBudget /
    // endTimeslice (SCHED_APPEND_CURRENT_TCB only when refill_ready &&
    // refill_sufficient; otherwise postpone); timerTick() itself only appends
    // in the non-MCS kernel. Here we just make sure the scheduler runs when a
    // new thread became pickable (awaken) or the current timeslice ended.
    if RESCHED_REQ[me & (MAX_CORES - 1)].load(Ordering::Acquire) {
        request_resched();
    }
}

pub fn kill_task(tid: usize) -> bool {
    if !valid_tid(tid) { return false; }
    {
        let p = task(tid).pref_cpu as usize;
        if p < MAX_CORES && p != crate::smp::this_cpu() && is_runnable_state(task(tid).state) {
            let _ = remote_stall(Some(p));
        }
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_UNUSED || t.state == ST_DEAD { return false; }
    ipc::cancel_ipc_locked(tid);
    fpu_release(tid);
    t.state = ST_DEAD;
    note_dead_task();
    crate::object::release_task_objects(tid);
    let _ = crate::sched::return_donated_sc_locked(tid);
    true
}

/// seL4 `isCurDomainExpired`: with the default single-entry domain schedule
/// (`dsched[0] = dschedule_make(0, DSCHED_MAX_DURATION)`) the domain never
/// expires. Conservative check: true if a multi-entry schedule is configured
/// or the current core's domain time is zero (so the signal fastpath falls
/// back to the slow path where the scheduler can switch domains).
#[inline]
pub(crate) fn domain_expired() -> bool {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    if unsafe { *DOMAIN_TIME[c].get() } == 0 { return true; }
    // A configured multi-entry domain schedule may expire between ticks.
    unsafe { !dsched_is_end_marker((*DOMAIN_SCHEDULE.get())[1]) }
}

/// seL4 `refill_unblock_check`: called when a thread bound to a sporadic SC
/// becomes runnable (e.g. Resume or IPC wake), advancing the SC head refill to
/// now and merging overlapping replenishments.
pub fn sc_unblock_check(tid: usize) {
    if tid == 0 || tid >= task_count() { return; }
    let sc = task_ref(tid).sc_obj;
    if sc != 0 && crate::object::sc_live(sc) {
        crate::object::sc_refill_unblock(sc, crate::clock::now());
    }
}

pub fn resume_task(tid: usize) -> bool {
    if !valid_tid(tid) { return false; }
    let _l = crate::sync::SCHED.lock();
    // seL4 restart(): only stopped threads (Inactive/BlockedOn*/Restart).
    let st = task_ref(tid).state;
    if !(st == ST_BLOCKED || st == ST_SUSPENDED || st == ST_FAULTED || st == ST_INACTIVE) {
        return false;
    }
    if task_ref(tid).state == ST_BLOCKED {
        ipc::cancel_ipc_locked(tid);
    }
    let t = task_mut(tid);
    t.fault = crate::object::FaultInfo::null();
    // seL4: Restart state; the thread is only enqueued if it has a usable
    // scheduling context (no SC or a released/non-sporadic SC).
    t.state = ST_RESTART;
    let sc_ok = t.sc_obj == 0 || !crate::object::sc_live(t.sc_obj)
        || crate::object::sc_released_for_tcb(t.sc_obj, tid);
    if sc_ok {
        sc_unblock_check(tid);
        rq_enqueue_locked(tid);
        request_resched();
    }
    true
}

pub fn reset_task_slot(tid: usize, t: &mut Task) {
    if t.sched_queued { rq_remove_locked(tid); }
    if t.tcb_obj != 0 {
        // TCB-bound slot: the memory is the TCB object, not a scheduler slot
        // to wipe. Detach the tid so it can be reused.
        detach_task_slot(tid);
        return;
    }
    crate::object::unbind_tcb_task(tid);
    // A detached slot maps to the shared empty Task; only wipe a real
    // per-slot Task (never the shared sentinel or tid 0's static state).
    if (t as *mut Task) != EMPTY_TASK.get() && (t as *mut Task) != TASK0.get() {
        *t = Task::new();
    }
    detach_task_slot(tid);
}

static DEAD_TASKS: AtomicUsize = AtomicUsize::new(0);
pub fn note_dead_task() { DEAD_TASKS.fetch_add(1, Ordering::Relaxed); }
pub fn reclaim_dead() {
    if DEAD_TASKS.load(Ordering::Relaxed) == 0 { return; }
    let cur_tid = cur();
    let active = if cur_tid != 0 && valid_tid(cur_tid) { task(cur_tid).cr3 & !0xfff }
                 else { crate::arch::read_space() & !0xfff };
    let _l = crate::sync::SCHED.lock();
    let mut remaining = 0usize;
    for i in 1..task_count() {
        if i == cur_tid { continue; }
        let t = task_mut(i);
        if t.state != ST_DEAD { continue; }
        let reclaimable = t.cr3 != 0 && (t.shared_vspace || (t.cr3 & !0xfff) != active);
        if reclaimable {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            free_ipc_buffer(t);
            reset_task_slot(i, t);
        } else {
            remaining += 1;
        }
    }
    DEAD_TASKS.store(remaining, Ordering::Relaxed);
}

/// seL4 `possibleSwitchTo`: if the target is runnable and higher priority than
/// the current thread (or the current thread is blocking), switch to it.
pub(crate) fn possible_switch_to(target: usize) {
    if !valid_tid(target) || target == cur() { return; }
    if !is_runnable_state(task(target).state) { return; }
    let _l = crate::sync::sched_lock();
    rq_enqueue_locked(target);
    request_resched();
}

pub(crate) fn rq_enqueue_locked_pub(tid: usize) {
    let _l = crate::sync::SCHED.lock();
    rq_enqueue_locked(tid);
}

pub(crate) fn wake(tid: usize) {
    let t = task_mut(tid);
    if t.state == ST_BLOCKED {
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
        request_resched();
    }
}

// ---- Endpoint queues and messages ----
pub const MAX_XFER_CAPS: usize = 3;
pub const MSG_WORDS: usize = 120;
pub const MR_COUNT: usize = 4;

/// Per-endpoint wait queues. A real Endpoint object owns one of these.
#[derive(Clone, Copy)]
pub struct Endpoint {
    pub senders: WaitQ,
    pub receivers: WaitQ,
}
impl Endpoint {
    pub const fn new() -> Endpoint { Endpoint { senders: WaitQ::new(), receivers: WaitQ::new() } }
}

#[derive(Clone, Copy)]
pub struct CapXfer {
    pub caps: [Cap; MAX_XFER_CAPS],
    /// seL4 excaprefs: the source slot each extra cap came from, so invocations
    /// like ASIDPoolAssign can write the updated cap back (slot.set).
    pub slots: [Option<crate::cspace::SlotRef>; MAX_XFER_CAPS],
    pub n: usize,
}
impl CapXfer {
    pub const fn empty() -> Self {
        CapXfer { caps: [crate::cap::EMPTY_CAP; MAX_XFER_CAPS],
                  slots: [None; MAX_XFER_CAPS], n: 0 }
    }
    pub fn push(&mut self, c: Cap, slot: crate::cspace::SlotRef) {
        if self.n < MAX_XFER_CAPS {
            self.caps[self.n] = c;
            self.slots[self.n] = Some(slot);
            self.n += 1;
        }
    }
}
pub const EMPTY_XFER: CapXfer = CapXfer { caps: [crate::cap::EMPTY_CAP; MAX_XFER_CAPS], slots: [None; MAX_XFER_CAPS], n: 0 };

#[cfg(target_arch = "riscv64")]
pub const IPC_BUF_VA: u64 = 0x23_1000_0000;
#[cfg(not(target_arch = "riscv64"))]
pub const IPC_BUF_VA: u64 = 0x80_3000_0000;

#[derive(Clone, Copy)]
pub struct Msg {
    pub words: [u64; MSG_WORDS],
    pub len: usize,
    pub label: u64,
    pub xfer: CapXfer,
    pub badge: u64,
    pub caps_unwrapped: u64,
    pub reply_to: i32,
}
impl Msg {
    pub const fn empty() -> Self {
        Msg { words: [0; MSG_WORDS], len: 0, label: 0, xfer: EMPTY_XFER, badge: 0, caps_unwrapped: 0, reply_to: -1 }
    }
    pub fn one(word: u64) -> Self {
        let mut w = [0u64; MSG_WORDS];
        w[0] = word;
        Msg { words: w, len: 1, label: 0, xfer: EMPTY_XFER, badge: 0, caps_unwrapped: 0, reply_to: -1 }
    }
}

#[derive(Clone, Copy)]
pub struct WaitQ {
    head: u32,
    tail: u32,
}
impl WaitQ {
    pub const fn new() -> WaitQ { WaitQ { head: 0, tail: 0 } }
    #[inline] pub fn head(&self) -> u32 { self.head }
    #[inline] pub fn is_empty(&self) -> bool { self.head == 0 }
    #[inline] pub fn peek(&self) -> Option<usize> { Self::link_get(self.head) }
    fn link_get(v: u32) -> Option<usize> { if v == 0 { None } else { Some((v - 1) as usize) } }
    fn enc(tid: usize) -> u32 { (tid + 1) as u32 }
    #[inline(always)]
    pub fn push(&mut self, tid: usize) {
        if !valid_tid(tid) { return; }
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
    /// Append an already-validated tid (fastpath: the receiver tid was checked
    /// earlier in the same critical section; avoids re-checking valid_tid and a
    /// second table lookup on the common empty-queue case).
    #[inline(always)]
    pub fn push_valid(&mut self, tid: usize) {
        let t = task_mut_fast(tid);
        t.ep_prev = self.tail;
        t.ep_next = 0;
        if self.tail != 0 {
            if let Some(pt) = Self::link_get(self.tail) { task_mut_fast(pt).ep_next = Self::enc(tid); }
        } else {
            self.head = Self::enc(tid);
        }
        self.tail = Self::enc(tid);
    }
    #[inline]
    pub fn pop(&mut self) -> Option<usize> {
        let h = Self::link_get(self.head)?;
        self.remove(h);
        Some(h)
    }
    /// seL4 fastpath dequeue: pop the head node whose tid is already known
    /// (`head == tid`), avoiding valid_tid and the linked-list walk when the
    /// queue is a single node (the common fastpath case).
    #[inline(always)]
    pub fn pop_head_fast(&mut self, tid: usize) {
        let t = task_mut_fast(tid);
        let next = t.ep_next;
        t.ep_prev = 0;
        t.ep_next = 0;
        t.ep_side = 0;
        self.head = next;
        if next != 0 {
            if let Some(nt) = Self::link_get(next) { task_mut_fast(nt).ep_prev = 0; }
        } else {
            self.tail = 0;
        }
    }
    #[inline(always)]
    pub fn remove(&mut self, tid: usize) {
        if !valid_tid(tid) { return; }
        let t = task_mut(tid);
        let prev = t.ep_prev;
        let next = t.ep_next;
        t.ep_prev = 0;
        t.ep_next = 0;
        t.ep_side = 0;
        if prev != 0 {
            if let Some(pt) = Self::link_get(prev) { task_mut(pt).ep_next = next; }
        } else { self.head = next; }
        if next != 0 {
            if let Some(nt) = Self::link_get(next) { task_mut(nt).ep_prev = prev; }
        } else { self.tail = prev; }
    }
}

mod fastpath;
mod ipc;
pub mod mcs;
mod task;
pub use fastpath::*;
pub use ipc::*;
pub use mcs::*;
pub use task::*;

static BOOT_CR3: AtomicU64 = AtomicU64::new(0);
/// Count of tasks with a pending seL4 `tcbYieldTo` (avoids scanning the task
/// table on every context switch when no yield-to is in flight).
static YIELD_TO_PENDING: AtomicUsize = AtomicUsize::new(0);

pub fn run() {
    // Idle root as a kernel pointer (seL4 workspace root), consistent with
    // task.cr3 (pptr) and CORE.cr3_root (pptr).
    let boot_cr3 = crate::arch::read_space();
    BOOT_CR3.store(boot_cr3, Ordering::Relaxed);
    init_domain_schedule();
    ipc::reset_eps();
    unsafe {
        for i in 0..task_count() {
            if !(*TASKS_VEC.get()).as_ref().unwrap()[i].is_null() {
                task_mut(i).queued_send_ep = 0;
                task_mut(i).queued_recv_ep = 0;
            }
        }
    }
    unsafe {
        let _l = crate::sync::SCHED.lock();
        for c in 0..MAX_CORES {
            unsafe {
                (*RQ_L1.get())[c] = [0u64; MAX_DOMAINS];
                (*RQ_L2.get())[c] = [[0u64; L2_WORDS]; MAX_DOMAINS];
                (*RQ_HEADS.get())[c] = [[RqHead::new(); NUM_PRIORITIES]; MAX_DOMAINS];
            }
            RQ_COUNT[c].0.store(0, Ordering::Release);
        }
        for i in 1..task_count() {
            if is_runnable_state(task(i).state) { rq_enqueue_locked(i); }
        }
    }
    let me = crate::smp::this_cpu();
    unsafe {
        task_mut(0).state = ST_RUNNABLE;
        task_mut(0).cr3 = boot_cr3;
        task_mut(0).fpu_disabled = true;
        CORE[me & (MAX_CORES - 1)].cur_tid.store(0, Ordering::Relaxed);
    }
    SCHED_ACTIVE.store(true, Ordering::Relaxed);
    mcs::init_core();
    init_kernel_stack(me);
    return_to_user();
}

fn any_runnable() -> bool {
    for i in 1..task_count() {
        if is_runnable_state(task(i).state) { return true; }
    }
    false
}

/// seL4 `tcbInReleaseQueue`: a runnable thread is postponed iff it sits in
/// the release queue (postpone() adds it there; awaken() removes it once the
/// head refill is ready). Round-robin threads are never postponed.
#[inline(always)]
fn sc_task_postponed(tid: usize, _now: u64) -> bool {
    let t = task(tid);
    if t.sc_obj == 0 || t.sc_period() == 0 { return false; }
    t.rel_queued
}

fn any_pickable() -> bool {
    let now = crate::clock::now();
    for i in 1..task_count() {
        let t = task(i);
        if !is_runnable_state(t.state) { continue; }
        if !sc_task_postponed(i, now) { return true; }
    }
    false
}

fn all_user_tasks_done() -> bool {
    for i in 1..task_count() {
        let s = task(i).state;
        if is_runnable_state(s) || s == ST_BLOCKED { return false; }
    }
    true
}

pub fn task_run_info(tid: usize) -> (u64,u64,u64,u64) {
    let n = task(tid);
    (n.cr3, n.entry, n.user_rsp, 0)
}

pub fn ap_sched_init(core: usize) {
    let idle_cr3 = crate::arch::read_space();
    unsafe {
        CORE[core & (MAX_CORES - 1)].cur_tid.store(0, Ordering::Relaxed);
        if BOOT_CR3.load(Ordering::Relaxed) == 0 { BOOT_CR3.store(idle_cr3, Ordering::Relaxed); }
        let c = core & (MAX_CORES - 1);
        *DOMAIN_SCHEDULE_IDX[c].get() = *DOMAIN_SCHEDULE_IDX[0].get();
        *DOMAIN_TIME[c].get() = *DOMAIN_TIME[0].get();
        *SCHED_DOMAIN[c].get() = *SCHED_DOMAIN[0].get();
    }
    mcs::init_core();
    AP_READY[core & (MAX_CORES - 1)].0.store(true, Ordering::Relaxed);
    crate::smp::AP_READY_ANY.store(true, Ordering::Relaxed);
}

pub fn ap_scheduler_loop(core: usize) -> ! {
    let core = core & (MAX_CORES - 1);
    ap_sched_init(core);
    crate::smp::AP_STAGE[core].0.store(10, Ordering::SeqCst);
    while !crate::smp::AP_GO.load(Ordering::SeqCst) {
        for _ in 0..1024 { unsafe { arch_spin_hint() } }
    }
    crate::smp::AP_STAGE[core].0.store(11, Ordering::SeqCst);
    crate::smp::enable_lapic_timer_periodic(0x20);
    crate::cpu::enable_interrupts();
    init_kernel_stack(core);
    return_to_user();
}

/// Deliver a user-mode fault (seL4 `handleFault`): record the fault in the TCB
/// and send it to the thread's fault endpoint.
pub fn deliver_user_fault(words: &[u64], vector: u64, addr: u64, _rip: u64, err: u64) {
    let tid = cur();
    if tid == 0 { return; }
    let n = words.len().min(crate::arch::TRAP_WORDS);
    let (is_vm, instr, fsr_or_code, number) = crate::arch::classify_fault(vector, err);
    {
        let t = task_mut_fast(tid);
        // The TCB object's state region IS the scheduler Task when bound, so
        // writing the registers through the Task is enough in the common case;
        // only mirror to the TCB object when the slot is detached.
        for i in 0..n { t.regs[i] = words[i]; }
        t.regs_valid = true;
        if t.tcb_obj != 0 {
            let state = crate::object::tcb_state_ptr(t.tcb_obj).unwrap_or(0) as *const Task;
            if (t as *const Task) != state { crate::object::tcb_set_regs(t.tcb_obj, words); }
        }
        t.fault = if is_vm {
            crate::object::FaultInfo {
                ty: crate::abi::FAULT_VM,
                addr,
                instruction_fault: instr,
                fsr: fsr_or_code,
                ..crate::object::FaultInfo::null()
            }
        } else {
            crate::object::FaultInfo {
                ty: crate::abi::FAULT_USER_EXCEPTION,
                number,
                code: fsr_or_code,
                ..crate::object::FaultInfo::null()
            }
        };
        t.lookup_fault = crate::error::LookupFault::none();
    }
    // seL4 MCS: the fault path runs inside MCS_DO_IF_BUDGET (updateTimestamp +
    // checkBudgetRestart); the fault handling is charged to the faulting
    // thread's scheduling context before the fault is delivered.
    mcs::update_timestamp();
    let _ = mcs::check_budget_restart();
    crate::syscall::handle_fault_pub(tid);
    // seL4: after the fault is delivered the thread is blocked on reply (or
    // Inactive when it has no fault handler), never left Runnable. The trap
    // return path (`finish_user_trap`) performs the actual reschedule.
}

/// Preemption point for long-running kernel operations (seL4 `preemptionPoint`).
/// Lets pending timer interrupts run between chunks of a large untyped reset.
pub fn preempt_point() {
    // Syscalls run with interrupts disabled (seL4); briefly open a window
    // for a pending tick, then restore the disabled state.
    crate::cpu::enable_interrupts();
    for _ in 0..16 { core::hint::spin_loop(); }
    crate::cpu::disable_interrupts();
}

/// seL4 `invokeSchedContext_YieldTo`: wake the target thread (if blocked) and
/// schedule it before the caller. `lower_prio` requests dequeue/enqueue of the
/// target at the end of its ready queue (same as seL4 when the target has
/// lower priority than the caller).
pub fn yield_to(caller: usize, target: usize, lower_prio: bool) {
    let _ = lower_prio;
    // seL4 invokeSchedContext_YieldTo: clear any pending tcbYieldTo on the
    // caller (complete the previous yield), then yield to the target's SC.
    // If the target is runnable and its priority is lower than ours (or the
    // target is on another core), it is enqueued and the caller returns now;
    // otherwise the caller records tcbYieldTo and the target runs next
    // (the caller is requeued behind it).
    let t = task_ref(target);
    let target_schedulable = is_runnable_state(t.state);
    let cur_prio = task_ref(caller).prio;
    let tprio = t.prio;
    let mut yielded = false;
    {
        let _l = crate::sync::SCHED.lock();
        let ct = task_mut(caller);
        if ct.tcb_yield_to != 0 {
            ct.tcb_yield_to = 0;
            YIELD_TO_PENDING.fetch_sub(1, Ordering::Relaxed);
        }
        if target_schedulable && tprio >= cur_prio {
            // seL4 invokeSchedContext_YieldTo: target schedulable and not
            // lower priority -> set tcbYieldTo on the caller and scYieldFrom
            // on the target; both are enqueued and the target runs next.
            ct.tcb_yield_to = task_ref(target).sc_obj;
            YIELD_TO_PENDING.fetch_add(1, Ordering::Relaxed);
            task_mut(target).sc_yield_from = caller as i32;
            if valid_tid(target) { rq_remove_locked(target); rq_enqueue_locked(target); }
            yielded = true;
        } else if target_schedulable {
            // seL4: lower-priority target -> dequeue/re-enqueue it and return
            // now (caller continues; no yield-to pending, no budget charge).
            rq_remove_locked(target);
            rq_enqueue_locked(target);
        }
        // Not schedulable: return now, leave the target's state untouched.
    }
    if yielded {
        // The caller yields its timeslice; the target is enqueued and the
        // caller is moved to the back of the run queue.
        yield_budget(caller);
        request_resched();
    }
}

pub fn set_pref_cpu_pub(tid: usize, core: u8) {
    if tid == 0 || tid >= task_count() { return; }
    if core as usize >= MAX_CORES { return; }
    let _l = crate::sync::SCHED.lock();
    let old = task(tid).pref_cpu;
    if old == core { return; }
    // seL4 migrateTCB: release the old core's FPU ownership first.
    fpu_release(tid);
    // seL4 migrateTCB: dequeue from the old core's run queue and enqueue on the
    // new core if runnable.
    rq_remove_locked(tid);
    task_mut(tid).pref_cpu = core;
    if is_runnable_state(task(tid).state) { rq_enqueue_locked(tid); }
    if old as usize != (crate::smp::this_cpu() & (MAX_CORES - 1)) {
        #[cfg(target_arch = "x86_64")]
        crate::arch::x86_64::smp::send_resched_ipi(old as usize);
        #[cfg(target_arch = "aarch64")]
        crate::arch::aarch64::smp::send_resched_ipi(old as usize);
        #[cfg(target_arch = "riscv64")]
        crate::arch::riscv64::smp::send_resched_ipi(old as usize);
    }
}

/// Request a reschedule at the next syscall return point (seL4
/// rescheduleRequired / possibleSwitchTo for a higher-priority runnable task).
static RESCHED_REQ: [core::sync::atomic::AtomicBool; MAX_CORES] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CORES];

pub fn possible_switch_to_pub(target: usize) {
    if !valid_tid(target) || !is_runnable_state(task(target).state) { return; }
    if cur() == target { return; }
    let _l = crate::sync::sched_lock();
    rq_enqueue_locked(target);
    request_resched();
}

pub fn take_resched_req() -> bool {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    RESCHED_REQ[c].swap(false, Ordering::AcqRel)
}
