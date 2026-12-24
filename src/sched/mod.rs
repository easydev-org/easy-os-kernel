//! Scheduler and thread management (seL4 task model).

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use crate::sync::SyncCell;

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

/// Soft sanity bound only (tids are `usize`; the task table grows on demand
/// like seL4's TCB object table, bounded by memory/CSpace, not a fixed array).
/// Hard memory-safety bound on the task table while `Task` still lives in a
/// separate table from the TCB object (seL4 has no fixed table: a thread *is*
/// its TCB carved from untyped). Kept as an explicit upper bound for the
/// PMM-backed `Task` allocations; audit 4.5 model convergence target.
pub const TASK_TABLE_HARD_LIMIT: usize = 65536;
pub const KSTACK: usize = 32768;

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

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FpuArea(pub [u8; 1024]);

impl FpuArea {
    pub const fn init_state() -> Self {
        #[cfg(not(target_arch = "x86_64"))]
        { FpuArea([0u8; 1024]) }
        #[cfg(target_arch = "x86_64")]
        {
            let mut b = [0u8; 1024];
            b[0] = 0x7f; b[1] = 0x03;
            b[4] = 0xff; b[5] = 0xff;
            b[24] = 0x80; b[25] = 0x1f;
            b[512] = 0x07;
            FpuArea(b)
        }
    }
}

#[repr(C, align(64))]
pub struct Task {
    pub state: u8,
    pub cr3: u64,
    pub pcid: u16,
    pub kstack_top: u64,
    pub kstack_phys: u64,
    pub ipcbuf_phys: u64,
    pub ipcbuf_va: u64,
    pub kctx: u64,
    pub entry: u64,
    pub user_rsp: u64,
    pub start_arg: u64,
    pub fpu_disabled: bool,
    pub caps: CapTable,
    pub cspace: u64,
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
    pub tlb_seen: u32,
    // blocking
    pub blk_kind: u8,
    pub blk_obj: u64,
    pub blk_badge: u64,
    pub blk_can_grant: bool,
    pub blk_can_grant_reply: bool,
    pub blk_is_call: bool,
    pub msg: Msg,
    pub msg_len: usize,
    pub last_badge: u64,
    pub recv_extra_caps: u64,
    pub recv_caps_unwrapped: u64,
    /// Caller blocked on reply: the Reply object id linking back to it.
    pub pending_reply_obj: u64,
    /// Reply object this thread was holding before it made its current Call
    /// (nested Call chain, restored when the callee replies).
    pub saved_reply_obj: u64,
    /// Receiver: the caller tid currently awaiting its reply.
    pub pending_reply_to: i32,
    pub pending_reply_seq: u64,
    pub call_seq: u64,
    pub call_server: i32,
    pub parent: i32,
    pub fault: crate::object::FaultInfo,
    pub lookup_fault: crate::error::LookupFault,
    pub faulting: bool,
    pub exit_code: i64,
    pub waking_at: u64,
    pub unpark_pending: bool,
    pub pref_cpu: u8,
    pub prio: u8,
    pub domain: u8,
    pub mcp: u8,
    pub sc_budget: u64,
    pub sc_period: u64,
    pub sc_remaining: u64,
    pub sc_period_end: u64,
    pub sc_obj: u64,
    pub sc_refill_idx: u8,
    pub sc_donated_from: i32,
    /// seL4 scYieldFrom target (task tid, -1 = none).
    pub sc_yield_from: i32,
    pub ticks_run: u64,
    pub queued_send_ep: i32,
    pub queued_recv_ep: i32,
    pub ep_prev: u32,
    pub ep_next: u32,
    pub ep_side: u8,
    pub fpu: FpuArea,
}

pub const NO_EP: i32 = -1;

impl Task {
    const fn new() -> Self {
        Task {
            state: ST_UNUSED,
            cr3: 0, pcid: 0, kstack_top: 0, kstack_phys: 0, ipcbuf_phys: 0, ipcbuf_va: 0,
            kctx: 0, entry: 0, user_rsp: 0, start_arg: 0, fpu_disabled: false,
            caps: CapTable::new(), cspace: 0,
            root_cap: crate::cap::EMPTY_CAP,
            ipcbuf_cap: crate::cap::EMPTY_CAP,
            fault_cap: crate::cap::EMPTY_CAP,
            timeout_cap: crate::cap::EMPTY_CAP,
            bound_ntfn: 0, tcb_obj: 0, vcpu_obj: 0,
            regs: [0u64; crate::arch::TRAP_WORDS], regs_valid: false, tls_base: 0,
            shared_vspace: false, tlb_seen: 0,
            blk_kind: BLK_NONE, blk_obj: 0, blk_badge: 0, blk_can_grant: false,
            blk_can_grant_reply: false, blk_is_call: false,
            msg: Msg::empty(), msg_len: 0, last_badge: 0,
            recv_extra_caps: 0, recv_caps_unwrapped: 0,
            pending_reply_obj: 0, saved_reply_obj: 0, pending_reply_to: -1, pending_reply_seq: 0,
            call_seq: 0, call_server: -1, parent: -1,
            fault: crate::object::FaultInfo::null(),
            lookup_fault: crate::error::LookupFault::none(),
            faulting: false, exit_code: 0, waking_at: 0, unpark_pending: false,
            pref_cpu: 0, prio: 128, domain: 0, mcp: 255,
            sc_budget: 0, sc_period: 0, sc_remaining: 0, sc_period_end: 0,
            sc_obj: 0, sc_refill_idx: 0, sc_donated_from: -1, sc_yield_from: -1, ticks_run: 0,
            queued_send_ep: NO_EP, queued_recv_ep: NO_EP,
            ep_prev: 0, ep_next: 0, ep_side: 0,
            fpu: FpuArea::init_state(),
        }
    }
}

static TASKS_VEC: SyncCell<Option<alloc::vec::Vec<*mut Task>>> = SyncCell::new(None);
const TCB_FRAMES: usize =
    (core::mem::size_of::<Task>() + crate::pmm::FRAME_SIZE - 1) / crate::pmm::FRAME_SIZE;

/// The growable task table (index = tid). Grows on demand.
fn tasks_vec() -> &'static mut alloc::vec::Vec<*mut Task> {
    unsafe {
        if (*TASKS_VEC.get()).is_none() {
            let mut v = alloc::vec::Vec::new();
            v.push(core::ptr::null_mut()); // tid 0 = idle/root context
            *TASKS_VEC.get() = Some(v);
        }
        (*TASKS_VEC.get()).as_mut().unwrap()
    }
}

/// Number of task slots currently allocated (tid < task_count()).
pub fn task_count() -> usize { tasks_vec().len() }
#[inline]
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

fn ensure_task(i: usize) -> *mut Task {
    if i >= TASK_TABLE_HARD_LIMIT { return core::ptr::null_mut(); }
    unsafe {
        let tasks = tasks_vec();
        if i >= tasks.len() {
            tasks.resize(i + 1, core::ptr::null_mut());
        }
        if tasks[i].is_null() {
            let phys = match crate::pmm::alloc_meta_contiguous(TCB_FRAMES) {
                Some(p) => p,
                None => return core::ptr::null_mut(),
            };
            let t = phys as *mut Task;
            core::ptr::write(t, Task::new());
            tasks[i] = t;
        }
        tasks[i]
    }
}

pub const MAX_CORES: usize = 8;
#[repr(C, align(64))]
pub struct Pad64<T>(pub T);
static CUR_BY_CORE: [Pad64<AtomicUsize>; MAX_CORES] = [const { Pad64(AtomicUsize::new(0)) }; MAX_CORES];
static IDLE_KCTX: [SyncCell<u64>; MAX_CORES] = [const { SyncCell::new(0) }; MAX_CORES];
static IDLE_FPU: [SyncCell<FpuArea>; MAX_CORES] = [const { SyncCell::new(FpuArea::init_state()) }; MAX_CORES];
static IDLE_CR3: [SyncCell<u64>; MAX_CORES] = [const { SyncCell::new(0) }; MAX_CORES];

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
    unsafe {
        *DOMAIN_SCHEDULE_START.get() = index;
        for c in 0..MAX_CORES {
            *DOMAIN_TIME[c].get() = 0;
            // seL4: ksDomScheduleIdx = domScheduleLength - 2, so the next
            // `nextDomain` increment lands on the end marker and wraps to start.
            *DOMAIN_SCHEDULE_IDX[c].get() = DOMAIN_SCHEDULE_LEN - 2;
        }
    }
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

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("switch_x86.S"));
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(include_str!("switch_a64.S"));
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(include_str!("switch_rv.S"));

#[repr(C)]
pub struct SwitchMeta {
    pub cr3: u64,
    pub tss_rsp0_addr: u64,
    pub gs_rsp_addr: u64,
    pub kstack_top: u64,
    pub fpu_flags: u64,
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
extern "C" {
    fn switch_context(old_sp: *mut u64, new_sp: u64, old_fpu: *mut u8, new_fpu: *const u8,
                      meta: *const SwitchMeta);
}

// ---- Task bootstrap ----
#[no_mangle]
pub extern "C" fn task_bootstrap() -> ! {
    let me = cur();
    let (cr3, entry, user_rsp, start_arg) = { let t = task(me); (t.cr3, t.entry, t.user_rsp, t.start_arg) };
    if task(me).regs_valid && task(me).regs[crate::arch::UNIX_PC_IDX] != 0 {
        let w = task(me).regs;
        unsafe { user::enter_user_frame(cr3, w.as_ptr()) }
    } else {
        unsafe { user::enter_user_iretq(cr3, entry, user_rsp, start_arg) }
    }
}

fn cur() -> usize {
    let me = crate::smp::this_cpu();
    CUR_BY_CORE[me & (MAX_CORES - 1)].0.load(Ordering::Relaxed)
}

pub fn cur_tid() -> usize { cur() }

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

fn rq_remove_from_locked(core: usize, tid: usize) {
    let c = core & (MAX_CORES - 1);
    unsafe {
        let rq = &mut (*RQ.get())[c];
        rq.retain(|&t| t != tid);
        let n = rq.len();
        *RQ_LEN[c].get() = n;
        RQ_ATOMIC[c].0.store(n, Ordering::Release);
    }
}

pub fn ensure_task_pub(i: usize) -> *mut Task { ensure_task(i) }
pub fn task_mut(i: usize) -> &'static mut Task { unsafe { &mut *ensure_task(i) } }
pub fn task(i: usize) -> &'static Task { unsafe { &*ensure_task(i) } }

pub fn task_ref(i: usize) -> &'static Task { task(i) }
pub fn task_mut_ref(i: usize) -> &'static mut Task { task_mut(i) }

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

const KSTACK_FRAMES: usize = (KSTACK + crate::pmm::FRAME_SIZE - 1) / crate::pmm::FRAME_SIZE;

fn alloc_kstack() -> Option<(u64, u64)> {
    let base = crate::pmm::alloc_meta_contiguous(KSTACK_FRAMES)?;
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, KSTACK_FRAMES * crate::pmm::FRAME_SIZE) };
    let top = (base + KSTACK as u64) & !0xF;
    Some((base, top))
}

fn free_kstack(phys: u64) {
    if phys == 0 { return; }
    for p in 0..KSTACK_FRAMES {
        crate::pmm::free_meta_or_frame(phys + (p * crate::pmm::FRAME_SIZE) as u64);
    }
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

pub fn free_kstack_pub(phys: u64) { free_kstack(phys); }
/// Release a task's kernel stack once (TCB destroy / dead task reclaim).
pub fn free_task_kstack(tid: usize) {
    if tid == 0 || tid >= task_count() { return; }
    let t = task_mut(tid);
    if t.kstack_phys != 0 {
        let p = t.kstack_phys;
        t.kstack_phys = 0;
        free_kstack(p);
    }
}

pub fn init_task_kstack_on(tid: usize, kphys: u64) {
    if !valid_tid(tid) || kphys == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    let top = (kphys + KSTACK as u64) & !0xF;
    init_task_kstack(t, kphys, top);
}

fn init_task_kstack(t: &mut Task, phys: u64, top: u64) {
    t.kstack_phys = phys;
    t.kstack_top = top;
    #[cfg(target_arch = "x86_64")]
    {
        let ret_slot = (top - 8) as *mut u64;
        unsafe {
            *ret_slot = task_bootstrap as *const () as usize as u64;
            for k in 0..6 { *((top - 16 - k * 8) as *mut u64) = 0; }
        }
        t.kctx = top - 56;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let frame = (top - 104) as *mut u64;
        unsafe {
            for k in 0..13 { *frame.add(k) = 0; }
            *frame.add(11) = task_bootstrap as *const () as usize as u64;
        }
        t.kctx = top - 104;
    }
    #[cfg(target_arch = "riscv64")]
    {
        let frame = (top - 112) as *mut u64;
        unsafe {
            for k in 0..14 { *frame.add(k) = 0; }
            *frame.add(0) = task_bootstrap as *const () as usize as u64;
        }
        t.kctx = top - 112;
    }
}

// ---- Per-CPU ready queue ----
static RQ: SyncCell<[alloc::vec::Vec<usize>; MAX_CORES]> = SyncCell::new([const { alloc::vec::Vec::new() }; MAX_CORES]);
static RQ_LEN: [SyncCell<usize>; MAX_CORES] = [const { SyncCell::new(0) }; MAX_CORES];
static RQ_ATOMIC: [Pad64<core::sync::atomic::AtomicUsize>; MAX_CORES] = [
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
    const { Pad64(core::sync::atomic::AtomicUsize::new(0)) }, const { Pad64(core::sync::atomic::AtomicUsize::new(0)) },
];

fn rq_push_locked(core: usize, tid: usize) {
    let c = core & (MAX_CORES - 1);
    let added;
    unsafe {
        let rq = &mut (*RQ.get())[c];
        if rq.iter().any(|&t| t == tid) { return; }
        rq.push(tid);
        *RQ_LEN[c].get() = rq.len();
        RQ_ATOMIC[c].0.store(rq.len(), Ordering::Release);
        added = true;
    }
    // Cross-core wakeup: if work was enqueued on another core, send it a
    // reschedule IPI so it does not wait for its next timer tick (A36/A46).
    if added && c != (crate::smp::this_cpu() & (MAX_CORES - 1)) {
        #[cfg(target_arch = "x86_64")]
        crate::arch::x86_64::smp::send_resched_ipi(c);
        #[cfg(target_arch = "aarch64")]
        crate::arch::aarch64::smp::send_resched_ipi(c);
        #[cfg(target_arch = "riscv64")]
        crate::arch::riscv64::smp::send_resched_ipi(c);
    }
}

fn rq_remove_locked(tid: usize) {
    unsafe {
        for c in 0..MAX_CORES {
            let rq = &mut (*RQ.get())[c];
            rq.retain(|&t| t != tid);
            *RQ_LEN[c].get() = rq.len();
            RQ_ATOMIC[c].0.store(rq.len(), Ordering::Release);
        }
    }
}

fn rq_has_runnable_locked(core: usize) -> bool {
    let c = core & (MAX_CORES - 1);
    unsafe {
        for &tid in (*RQ.get())[c].iter() {
            if tid < task_count() && is_runnable_state(task(tid).state) { return true; }
        }
    }
    false
}

fn rq_pop_locked(core: usize) -> usize {
    let c = core & (MAX_CORES - 1);
    unsafe {
        loop {
            let rq = &mut (*RQ.get())[c];
            if rq.is_empty() { return 0; }
            let n = rq.len();
            let tc = task_count();
            let mut best: usize = 0;
            let mut best_prio: u16 = 0;
            let mut found = false;
            for k in 0..n {
                let t = rq[k];
                // seL4 postpone: a thread whose SC head refill is not ready
                // or has no budget stays postponed (release queue) until the
                // next tick advances its refill.
                if t < tc && sc_task_postponed(t, crate::clock::now()) { continue; }
                if t < tc {
                    let dom = task(t).domain;
                    let cur_dom = { *SCHED_DOMAIN[c].get() };
                    if cur_dom >= 0 && dom as i16 != cur_dom { continue; }
                }
                // seL4 priority: numerically larger priority is scheduled first.
                let p = if t < tc { task(t).prio as u16 } else { 0 };
                if !found || p > best_prio { best_prio = p; best = k; found = true; }
            }
            if !found { return 0; }
            let tid = rq.remove(best);
            *RQ_LEN[c].get() = rq.len();
            RQ_ATOMIC[c].0.store(rq.len(), Ordering::Release);
            if tid < task_count() && is_runnable_state(task(tid).state) {
                if task(tid).state == ST_RESTART { task_mut(tid).state = ST_RUNNABLE; }
                return tid;
            }
        }
    }
}

pub(crate) fn rq_enqueue_locked(tid: usize) {
    // pref_cpu == 0xff means "invalid/any CPU" (seL4 affinity): reset to the
    // current core instead of indexing rq[255] (B31).
    let p = task(tid).pref_cpu;
    let cpu = if p as usize >= MAX_CORES { crate::smp::this_cpu() & (MAX_CORES - 1) } else { p as usize };
    rq_push_locked(cpu, tid);
}

fn pick_next(from: usize) -> usize {
    let me = crate::smp::this_cpu() as u8;
    let next = rq_pop_locked(me as usize);
    if next != 0 { return next; }
    let c = me as usize & (MAX_CORES - 1);
    let idle_kctx = unsafe { *IDLE_KCTX[c].get() };
    if idle_kctx != 0 { return 0; }
    from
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
                let tid = CUR_BY_CORE[c].0.load(Ordering::Relaxed);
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
    let mask = (crate::object::vspace_tlbbitmap(root) & !(1u64 << me)) as u32;
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            let _ = remote_stall(Some(c));
        }
    }
    shootdown_vspace_sync(root, crate::object::vspace_pcid(root));
}

pub fn shootdown_vspace_sync(root: u64, _pcid: u16) {
    if root == 0 { return; }
    let me = crate::smp::this_cpu();
    #[cfg(target_arch = "x86_64")]
    if crate::paging::read_cr3() & !0xfff == root & !0xfff { crate::paging::flush_current_tlb(); }
    #[cfg(not(target_arch = "x86_64"))]
    if root == crate::arch::read_space() { crate::arch::tlb_flush_all(); }
    let mask = (crate::object::vspace_tlbbitmap(root) & !(1u64 << (me & 63))) as u32;
    if mask == 0 { return; }
    let epoch = TLB_EPOCH.fetch_add(1, core::sync::atomic::Ordering::AcqRel) + 1;
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 { crate::arch::send_tlb_shootdown(c); }
    }
    for c in 0..MAX_CORES {
        if mask & (1u32 << c) != 0 {
            while TLB_ACK[c].0.load(core::sync::atomic::Ordering::Acquire) < epoch {
                core::hint::spin_loop();
            }
        }
    }
}

type SwitchSet = (*mut u64, u64, *mut u8, *const u8, SwitchMeta);

fn switch_prep_locked(next: usize, keep_prev: bool) -> Option<SwitchSet> {
    let me = crate::smp::this_cpu();
    let c = me & (MAX_CORES - 1);
    let prev = cur();
    if prev == next { return None; }
    // seL4 activateThread: a task with tcbYieldTo completes the yield-to when
    // it is switched in (scYieldFrom is cleared, the yielder becomes runnable).
    if next != 0 && task(next).sc_yield_from >= 0 {
        let yf = task(next).sc_yield_from as usize;
        task_mut(next).sc_yield_from = -1;
        if yf != 0 && yf != next && valid_tid(yf) && task(yf).state == ST_BLOCKED {
            let t = task_mut(yf);
            t.state = ST_RUNNABLE;
            t.blk_kind = BLK_NONE;
            rq_enqueue_locked(yf);
        }
    }
    if keep_prev && prev != 0 && is_runnable_state(task(prev).state) { rq_enqueue_locked(prev); }
    unsafe {
        if prev != 0 && task(prev).cr3 != 0 { crate::object::vspace_switch_out(task(prev).cr3, c); }
        CUR_BY_CORE[c].0.store(next, Ordering::Relaxed);
        let (new_cr3, new_pcid, ntop) = if next == 0 {
            (*IDLE_CR3[c].get(), 0u16, task(0).kstack_top)
        } else {
            let n = task(next);
            (n.cr3, crate::object::vspace_pcid(n.cr3), n.kstack_top)
        };
        if next != 0 && new_cr3 != 0 { crate::object::vspace_switch_in(new_cr3, c); }
        let need_flush = next != 0 && new_cr3 != 0
            && crate::object::vspace_tlb_gen(new_cr3) != task(next).tlb_seen;
        if need_flush { task_mut(next).tlb_seen = crate::object::vspace_tlb_gen(new_cr3); }
        // seL4 lazyFPURestore: a thread with the FPU disabled starts from the
        // architectural default FPU state (fpuInitState) rather than stale
        // hardware/previous state.
        let next_fpu_disabled = next != 0 && task(next).fpu_disabled;
        if next_fpu_disabled {
            task_mut(next).fpu = FpuArea::init_state();
        }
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
        let new_rsp = if next == 0 { *IDLE_KCTX[c].get() } else { task(next).kctx };
        let old_slot = if prev == 0 { &mut *IDLE_KCTX[c].get() as *mut u64 }
                       else { &mut task_mut(prev).kctx as *mut u64 };
        let old_fpu = if prev == 0 { IDLE_FPU[c].get() as *mut FpuArea as *mut u8 }
                      else { &mut task_mut(prev).fpu as *mut FpuArea as *mut u8 };
        let new_fpu = if next == 0 { IDLE_FPU[c].get() as *const FpuArea as *const u8 }
                      else { &task(next).fpu as *const FpuArea as *const u8 };
        Some((old_slot, new_rsp, old_fpu, new_fpu, meta))
    }
}

fn switch_to(next: usize, keep_prev: bool) {
    let switch = {
        let _l = crate::sync::sched_lock();
        switch_prep_locked(next, keep_prev)
    };
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
    }
}

pub fn schedule() {
    let me = crate::smp::this_cpu();
    let c = me & (MAX_CORES - 1);
    let mut switch: Option<(*mut u64, u64, *mut u8, *const u8, SwitchMeta)> = None;
    {
        let _l = crate::sync::sched_lock();
        let prev = cur();
        if prev != 0 && is_runnable_state(task(prev).state) { rq_enqueue_locked(prev); }
        let next = pick_next(prev);
        if next != prev {
            unsafe {
                if prev != 0 && task(prev).cr3 != 0 { crate::object::vspace_switch_out(task(prev).cr3, c); }
                CUR_BY_CORE[c].0.store(next, Ordering::Relaxed);
                let (new_cr3, new_pcid, ntop) = if next == 0 {
                    (*IDLE_CR3[c].get(), 0u16, task(0).kstack_top)
                } else {
                    let n = task(next);
                    (n.cr3, crate::object::vspace_pcid(n.cr3), n.kstack_top)
                };
                if next != 0 && new_cr3 != 0 { crate::object::vspace_switch_in(new_cr3, c); }
                let need_flush = next != 0 && new_cr3 != 0
                    && crate::object::vspace_tlb_gen(new_cr3) != task(next).tlb_seen;
                if need_flush { task_mut(next).tlb_seen = crate::object::vspace_tlb_gen(new_cr3); }
                let next_fpu_disabled = next != 0 && task(next).fpu_disabled;
                if next_fpu_disabled {
                    task_mut(next).fpu = FpuArea::init_state();
                }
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
                let new_rsp = if next == 0 { *IDLE_KCTX[c].get() } else { task(next).kctx };
                let old_slot = if prev == 0 { &mut *IDLE_KCTX[c].get() as *mut u64 }
                               else { &mut task_mut(prev).kctx as *mut u64 };
                let old_fpu = if prev == 0 { IDLE_FPU[c].get() as *mut FpuArea as *mut u8 }
                              else { &mut task_mut(prev).fpu as *mut FpuArea as *mut u8 };
                let new_fpu = if next == 0 { IDLE_FPU[c].get() as *const FpuArea as *const u8 }
                              else { &task(next).fpu as *const FpuArea as *const u8 };
                switch = Some((old_slot, new_rsp, old_fpu, new_fpu, meta));
            }
        }
    }
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
    }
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
    task_mut(tid).domain = domain;
    true
}
pub fn task_domain_of(tid: usize) -> u8 {
    if tid >= task_count() { return 0; }
    task(tid).domain
}

/// seL4 MCS `handleYield`: `chargeBudget(head.rAmount)` consumes the current
/// refill of a sporadic SC (period != 0), postponing the thread until its next
/// refill. Round-robin SCs (budget == period, represented as period == 0) keep
/// their budget and simply move to the back of the scheduler queue.
pub fn yield_budget(tid: usize) {
    if !valid_tid(tid) { return; }
    let t = task_mut(tid);
    if t.sc_period != 0 {
        // seL4 handleYield: consumed = scConsumed + ksConsumed;
        // chargeBudget(head.rAmount, false); scConsumed = consumed. Charging the
        // remaining head refill consumes the rest of this period's budget and
        // postpones a sporadic SC until its next refill.
        let rem = t.sc_remaining;
        if rem > 0 && t.sc_obj != 0 {
            crate::object::sc_charge_consumed(t.sc_obj, rem);
        }
        t.sc_remaining = 0;
        if t.sc_period_end == 0 { t.sc_period_end = crate::clock::now() + t.sc_period; }
    }
    // Round-robin (period == 0): budget stays available; the thread simply
    // moves to the back of the ready queue (seL4 refill_head = head + tail).
}

pub fn preempt(from_user: bool) {
    if !SCHED_ACTIVE.load(Ordering::Relaxed) || !from_user { return; }
    let me = crate::smp::this_cpu();
    if me != 0 && !AP_READY[me & (MAX_CORES - 1)].0.load(Ordering::Relaxed) { return; }
    let _ = service_stall_request(true);
    schedule();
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
    t.state = ST_DEAD;
    crate::object::release_task_objects(tid);
    let _ = crate::sched::return_donated_sc_locked(tid);
    true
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
    }
    true
}

pub fn reset_task_slot(tid: usize, t: &mut Task) {
    crate::object::unbind_tcb_task(tid);
    *t = Task::new();
}

pub fn reclaim_dead() {
    let active = paging::read_cr3() & !0xfff;
    let _l = crate::sync::SCHED.lock();
    for i in 1..task_count() {
        let t = task_mut(i);
        let reclaimable = t.state == ST_DEAD && t.cr3 != 0
            && (t.shared_vspace || (t.cr3 & !0xfff) != active);
        if reclaimable {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            if t.tcb_obj == 0 { free_kstack(t.kstack_phys); }
            free_ipc_buffer(t);
            reset_task_slot(i, t);
        }
    }
}

/// seL4 `possibleSwitchTo`: if the target is runnable and higher priority than
/// the current thread (or the current thread is blocking), switch to it.
pub(crate) fn possible_switch_to(target: usize) {
    let cur = cur();
    if !valid_tid(target) || target == cur { return; }
    if !is_runnable_state(task(target).state) { return; }
    let me = crate::smp::this_cpu() as u8;
    if task(target).pref_cpu != me { rq_enqueue_locked_pub(target); return; }
    if !is_runnable_state(task(cur).state) || task(target).prio > task(cur).prio {
        switch_to(target, is_runnable_state(task(cur).state));
    }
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
    fn link_get(v: u32) -> Option<usize> { if v == 0 { None } else { Some((v - 1) as usize) } }
    fn enc(tid: usize) -> u32 { (tid + 1) as u32 }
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
    pub fn pop(&mut self) -> Option<usize> {
        let h = Self::link_get(self.head)?;
        self.remove(h);
        Some(h)
    }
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

mod ipc;
mod task;
pub use ipc::*;
pub use task::*;

static BOOT_CR3: AtomicU64 = AtomicU64::new(0);

pub fn run() {
    let boot_cr3 = paging::read_cr3();
    BOOT_CR3.store(boot_cr3, Ordering::Relaxed);
    init_domain_schedule();
    ipc::reset_eps();
    unsafe {
        for i in 0..task_count() {
            if !(*TASKS_VEC.get()).as_ref().unwrap()[i].is_null() {
                task_mut(i).queued_send_ep = NO_EP;
                task_mut(i).queued_recv_ep = NO_EP;
                task_mut(i).call_server = -1;
            }
        }
    }
    unsafe {
        let _l = crate::sync::SCHED.lock();
        for c in 0..MAX_CORES { *RQ_LEN[c].get() = 0; RQ_ATOMIC[c].0.store(0, Ordering::Release); }
        for i in 1..task_count() {
            if is_runnable_state(task(i).state) { rq_enqueue_locked(i); }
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
        task_mut(0).fpu_disabled = true;
        CUR_BY_CORE[me & (MAX_CORES - 1)].0.store(0, Ordering::Relaxed);
        *IDLE_CR3[me & (MAX_CORES - 1)].get() = boot_cr3;
        *CURRENT.get() = 0;
    }
    SCHED_ACTIVE.store(true, Ordering::Relaxed);
    let mut no_progress_spins: u64 = 0;
    loop {
        crate::cpu::enable_interrupts();
        // seL4 kernel never exits the scheduler loop when all user threads are
        // suspended/inactive: it stays idle and keeps servicing interrupts and
        // IPC. Keep the loop alive (D48).
        if false && all_user_tasks_done() {
            return;
        }
        if !any_runnable() {
            no_progress_spins += 1;
            if no_progress_spins < 500_000 {
                for _ in 0..64 { unsafe { arch_spin_hint() } }
                continue;
            }
            if is_persistent() {
                no_progress_spins = 0;
                unsafe { arch_idle_irq() };
                continue;
            }
            // Round complete: all remaining tasks are blocked (idle servers).
            SCHED_ACTIVE.store(false, Ordering::Relaxed);
            for i in 1..task_count() {
                let t = task_mut(i);
                if t.state == ST_BLOCKED { t.state = ST_DEAD; }
            }
            reclaim_dead();
            let bcr3 = BOOT_CR3.load(Ordering::Relaxed);
            unsafe { if bcr3 != 0 { paging::load_cr3(bcr3); } }
            return;
        }
        no_progress_spins = 0;
        if RQ_ATOMIC[0].0.load(Ordering::Acquire) == 0 {
            // No work on this core: if another core has runnable work, idle
            // (interrupts enabled) instead of burning CPU in a spin loop.
            let other_work = (1..MAX_CORES).any(|c| RQ_ATOMIC[c].0.load(Ordering::Acquire) != 0);
            if other_work {
                unsafe { arch_idle_irq() };
            } else {
                for _ in 0..512 { unsafe { arch_spin_hint() } }
            }
            continue;
        }
        if !any_pickable() {
            unsafe { arch_idle_irq() };
            continue;
        }
        schedule();
        reclaim_dead();
    }
}

fn any_runnable() -> bool {
    for i in 1..task_count() {
        if is_runnable_state(task(i).state) { return true; }
    }
    false
}

/// True when a runnable thread must stay postponed because its tied SC's
/// head refill is not ready (rTime > now) or lacks budget (seL4 refill_ready /
/// refill_sufficient: release-queue/postpone state).
fn sc_task_postponed(tid: usize, now: u64) -> bool {
    let t = task(tid);
    if t.sc_obj == 0 || t.sc_period == 0 { return false; }
    if t.sc_remaining == 0 { return true; }
    !crate::object::sc_thread_pickable(t.sc_obj, now)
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
    (n.cr3, n.entry, n.user_rsp, n.kstack_top)
}

pub fn ap_sched_init(core: usize) {
    let idle_cr3 = paging::read_cr3();
    unsafe {
        CUR_BY_CORE[core & (MAX_CORES - 1)].0.store(0, Ordering::Relaxed);
        *IDLE_CR3[core & (MAX_CORES - 1)].get() = idle_cr3;
        *IDLE_KCTX[core & (MAX_CORES - 1)].get() = 0;
        let c = core & (MAX_CORES - 1);
        *DOMAIN_SCHEDULE_IDX[c].get() = *DOMAIN_SCHEDULE_IDX[0].get();
        *DOMAIN_TIME[c].get() = *DOMAIN_TIME[0].get();
        *SCHED_DOMAIN[c].get() = *SCHED_DOMAIN[0].get();
    }
    AP_READY[core & (MAX_CORES - 1)].0.store(true, Ordering::Relaxed);
}

pub fn ap_scheduler_loop(core: usize) -> ! {
    let core = core & (MAX_CORES - 1);
    ap_sched_init(core);
    crate::smp::AP_STAGE[core].0.store(10, Ordering::SeqCst);
    while !crate::smp::AP_GO.load(Ordering::SeqCst) {
        for _ in 0..1024 { unsafe { arch_spin_hint() } }
    }
    crate::smp::AP_STAGE[core].0.store(11, Ordering::SeqCst);
    crate::smp::enable_lapic_timer(0x20);
    crate::cpu::enable_interrupts();
    loop {
        crate::cpu::enable_interrupts();
        if RQ_ATOMIC[core].0.load(Ordering::Acquire) == 0 {
            for _ in 0..8192 { unsafe { arch_spin_hint() } }
            continue;
        }
        let has_work = { let _l = crate::sync::SCHED.lock(); rq_has_runnable_locked(core) };
        if has_work {
            crate::smp::AP_STAGE[core].0.store(12, Ordering::SeqCst);
            schedule();
            crate::smp::AP_STAGE[core].0.store(11, Ordering::SeqCst);
        } else {
            for _ in 0..8192 { unsafe { arch_spin_hint() } }
        }
    }
}

pub fn revoke_object_everywhere(id: u64) -> usize {
    let mut n = 0;
    for i in 0..task_count() {
        n += task_caps_mut(i).revoke_object(id);
    }
    let len = crate::object::object_count();
    for i in 0..len {
        if let Some(t) = crate::object::cnode_table_at(i) { n += t.revoke_object(id); }
    }
    n += crate::object::revoke_object_in_tcb_slots(id);
    n
}

/// Deliver a user-mode fault (seL4 `handleFault`): record the fault in the TCB
/// and send it to the thread's fault endpoint.
pub fn deliver_user_fault(words: &[u64], vector: u64, addr: u64, rip: u64, err: u64) {
    let tid = cur();
    if tid == 0 { return; }
    let n = words.len().min(crate::arch::TRAP_WORDS);
    let (is_vm, instr, fsr_or_code, number) = crate::arch::classify_fault(vector, err);
    {
        let t = task_mut(tid);
        for i in 0..n { t.regs[i] = words[i]; }
        t.regs_valid = true;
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
    // seL4 MCS: the fault path runs inside MCS_DO_IF_BUDGET (the fault handling
    // is charged to the faulting thread's scheduling context).
    {
        let t = task_ref(tid);
        if t.sc_obj != 0 { crate::object::sc_charge_consumed(t.sc_obj, 1); }
    }
    crate::syscall::handle_fault_pub(tid);
    // seL4: after the fault is delivered the thread is blocked on reply (or
    // Inactive when it has no fault handler), never left Runnable.
    let (faulting, st) = { let t = task_ref(tid); (t.faulting, t.state) };
    if faulting || st == ST_BLOCKED || st == ST_INACTIVE { schedule(); }
}

/// Preemption point for long-running kernel operations (seL4 `preemptionPoint`).
/// Lets pending timer interrupts run between chunks of a large untyped reset.
pub fn preempt_point() {
    crate::cpu::enable_interrupts();
    for _ in 0..16 { core::hint::spin_loop(); }
}

/// seL4 `invokeSchedContext_YieldTo`: wake the target thread (if blocked) and
/// schedule it before the caller. `lower_prio` requests dequeue/enqueue of the
/// target at the end of its ready queue (same as seL4 when the target has
/// lower priority than the caller).
pub fn yield_to(caller: usize, target: usize, lower_prio: bool) {
    let _ = lower_prio;
    let t = task_ref(target);
    if !is_runnable_state(t.state) { wake_task(target); }
    // seL4 decodeSchedContext_YieldTo: set tcbYieldTo on the target so that
    // when it next runs, activateThread sees tcbYieldTo and completes the
    // yield-to (scYieldFrom). Record the caller as the yield-from task.
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(target).sc_yield_from = caller as i32;
    }
    // The caller yields its timeslice; the target is enqueued and the caller is
    // moved to the back of the run queue.
    yield_budget(caller);
    schedule();
}

pub fn set_pref_cpu_pub(tid: usize, core: u8) {
    if tid == 0 || tid >= task_count() { return; }
    if core as usize >= MAX_CORES { return; }
    let _l = crate::sync::SCHED.lock();
    let old = task(tid).pref_cpu;
    if old == core { return; }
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
static RESCHED_REQ: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn possible_switch_to_pub(target: usize) {
    if !valid_tid(target) || !is_runnable_state(task(target).state) { return; }
    let me = crate::smp::this_cpu() as u8;
    if task(target).pref_cpu != me { return; }
    let cur = cur();
    if cur == target { return; }
    if !is_runnable_state(task(cur).state) || task(target).prio > task(cur).prio {
        RESCHED_REQ.store(true, Ordering::Release);
    }
}

pub fn take_resched_req() -> bool {
    RESCHED_REQ.swap(false, Ordering::AcqRel)
}
