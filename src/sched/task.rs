//! Task lifecycle helpers (seL4 model).
#![allow(dead_code)]

#![allow(unused_imports)]
use super::*;
use crate::abi::*;
use crate::cap::{ObjKind, Rights};

/// One loadable segment for user-space loaders (kept for arch `user` modules).
#[derive(Clone, Copy)]
pub struct Seg {
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub src: u64,
}

/// Allocate a free task slot. Caller MUST hold SCHED.
fn alloc_task_slot_locked() -> Option<usize> {
    for i in 1..task_count() {
        if task(i).state == ST_UNUSED { return Some(i); }
    }
    let active = paging::read_cr3() & !0xfff;
    for i in 1..task_count() {
        let t = task_mut(i);
        let reclaimable = t.state == ST_DEAD && t.cr3 != 0
            && (t.shared_vspace || (t.cr3 & !0xfff) != active);
        if reclaimable {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            free_ipc_buffer(t);
            reset_task_slot(i, t);
            return Some(i);
        }
    }
    // No free slot: grow the tid index (seL4: TCB count is bounded by memory
    // and CSpace). The slot stays detached until the caller binds a TCB object
    // (`bind_task_to_tcb_state`); no standalone Task memory is allocated here.
    let next = task_count();
    if next >= TASK_TABLE_HARD_LIMIT { return None; }
    if crate::sched::grow_task_index(next).is_none() { return None; }
    Some(next)
}

/// Allocate and map a per-thread IPC buffer page at `va` in `root`.
pub fn alloc_ipc_buffer_at(root: u64, va: u64) -> u64 {
    if root == 0 { return 0; }
    let phys = match crate::pmm::alloc_frame() { Some(p) => p, None => return 0 };
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, crate::pmm::FRAME_SIZE) };
    crate::arch::map_page(root, va, phys,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER);
    phys
}
/// Per-task IPC buffer VA: each task owns a distinct page so several tasks
/// sharing a VSpace (shared_vspace=true, e.g. TCBs bound to user-created
/// CNodes/VSpaces) never overwrite each other's IPC buffer mapping (B22).
pub fn ipc_buffer_va_for(tid: usize) -> u64 {
    IPC_BUF_VA + ((tid as u64) << 12)
}
pub fn alloc_ipc_buffer_for(root: u64, tid: usize) -> u64 {
    alloc_ipc_buffer_at(root, ipc_buffer_va_for(tid))
}
pub fn alloc_ipc_buffer(root: u64) -> u64 { alloc_ipc_buffer_at(root, IPC_BUF_VA) }

pub fn free_ipc_buffer(t: &mut Task) {
    let p = t.ipcbuf_phys;
    if p == 0 { return; }
    t.ipcbuf_phys = 0;
    // Kernel-allocated IPC buffers (root/child tasks created by the kernel) are
    // freed here; a user-supplied Frame cap (TCB_SetIPCBuffer) is owned by the
    // user's Frame object and must not be freed (A66).
    if t.ipcbuf_cap.is_null() { crate::pmm::free_frame(p); }
}

/// Per-task CSpace root CNode: fixed size, 4096 slots (root CNode size bits 12).
pub fn create_task_cspace(tid: usize) -> Option<u64> {
    if !valid_tid(tid) { return None; }
    let cn = crate::object::create(crate::object::ObjType::CNode)?;
    if let Some(t) = crate::object::cnode_table(cn) {
        if !t.init(ROOT_CNODE_SIZE_BITS as u8) { let _ = crate::object::destroy(cn); return None; }
    }
    crate::sched::set_task_cspace_meta(tid, cn);
    task_mut(tid).root_cap = Cap::cnode(cn, ROOT_CNODE_SIZE_BITS as u8, 0, (64 - ROOT_CNODE_SIZE_BITS) as u8);
    Some(cn)
}

pub fn task_cspace_of(tid: usize) -> Option<u64> {
    if !valid_tid(tid) { return None; }
    let cs = task(tid).cspace;
    if cs != 0 { Some(cs) } else { None }
}

pub fn set_task_cspace_existing(tid: usize, cnode_id: u64) {
    if !valid_tid(tid) { return; }
    crate::sched::set_task_cspace_meta(tid, cnode_id);
    task_mut(tid).root_cap = Cap::cnode(cnode_id, ROOT_CNODE_SIZE_BITS as u8, 0, (64 - ROOT_CNODE_SIZE_BITS) as u8);
}

pub fn set_task_cspace(tid: usize, cnode_id: u64, cap: Cap) -> bool {
    if !valid_tid(tid) || cnode_id == 0 { return false; }
    if crate::object::cnode_table(cnode_id).is_none() { return false; }
    let _l = crate::sync::SCHED.lock();
    crate::sched::set_task_cspace_meta(tid, cnode_id);
    task_mut(tid).root_cap = cap;
    true
}

/// Grant a capability at an explicit slot in the task's CSpace root.
pub fn give_cap_at(tid: usize, slot: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    let t = task_mut(tid);
    if t.caps.capacity() == 0 { let _ = t.caps.init(ROOT_CNODE_SIZE_BITS as u8); }
    let c = Cap::new(kind, rights, badge);
    let mdb = crate::cap::MdbNode::new(0, true, true, 0);
    if task_caps_mut(tid).insert_with_mdb(slot, c, mdb) { Some(slot) } else { None }
}

pub fn give_cap(tid: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    let t = task_mut(tid);
    if t.caps.capacity() == 0 { let _ = t.caps.init(ROOT_CNODE_SIZE_BITS as u8); }
    let root = task_caps_mut(tid);
    let slot = root.first_free()?;
    let c = Cap::new(kind, rights, badge);
    let mdb = crate::cap::MdbNode::new(0, true, true, 0);
    if task_caps_mut(tid).insert_with_mdb(slot, c, mdb) { Some(slot) } else { None }
}

/// Place a capability (with its full CNode/guard data) into a task slot.
pub fn give_cap_raw(tid: usize, slot: usize, cap: Cap) -> bool {
    let t = task_mut(tid);
    if t.caps.capacity() == 0 { let _ = t.caps.init(ROOT_CNODE_SIZE_BITS as u8); }
    let mdb = crate::cap::MdbNode::new(0, true, true, 0);
    task_caps_mut(tid).insert_with_mdb(slot, cap, mdb)
}

/// Create a user task running in a page-table root `root`. Starts suspended.
/// Like `spawn`, the TCB object is created first and the scheduler slot is
/// bound directly to its in-memory `tcb_t` (no standalone Task allocation).
pub fn create_task_in_space(parent: usize, root: u64, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    if root == 0 { return None; }
    let tcb_id = crate::object::create(crate::object::ObjType::Tcb)?;
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let _ = crate::sched::bind_task_to_tcb_state(tid, tcb_id);
    let t = task_mut(tid);
    t.tcb_obj = tcb_id;
    crate::object::tcb_set_tid(tcb_id, tid as i32);
    crate::object::tcb_set_entry_stack(tcb_id, entry, stack_top);
    t.cr3 = root;
    t.pcid = crate::object::vspace_pcid(root);
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    let _ = arg;
    t.state = ST_SUSPENDED;
    let _ = parent;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let _ = create_task_cspace(tid);
    crate::clock::map_into(root);
    let ipc_va = ipc_buffer_va_for(tid);
    t.ipcbuf_phys = alloc_ipc_buffer_at(root, ipc_va);
    t.ipcbuf_va = if t.ipcbuf_phys != 0 { ipc_va } else { 0 };
    Some(tid)
}

pub fn set_tls_base(tid: usize, base: u64) {
    if !valid_tid(tid) { return; }
    let _l = crate::sync::SCHED.lock();
    crate::object::tcb_set_tls_for_task(tid, base);
}

pub fn get_tls_base(tid: usize) -> Option<u64> {
    if !valid_tid(tid) { return None; }
    Some(task(tid).tls_base)
}

pub fn task_space_root(tid: usize) -> u64 { task(tid).cr3 }

pub fn set_priority(tid: usize, prio: u8) {
    if !valid_tid(tid) { return; }
    let _l = crate::sync::SCHED.lock();
    // seL4 MCS setPriority: a queued or running runnable thread is dequeued,
    // re-prioritised and re-enqueued; a blocked thread is simply updated.
    let was_queued = task_ref(tid).sched_queued;
    if was_queued { rq_remove_locked(tid); }
    let tcb = task(tid).tcb_obj;
    if tcb != 0 { crate::object::tcb_set_prio(tcb, prio); }
    task_mut(tid).prio = prio;
    if was_queued || is_runnable_state(task_ref(tid).state) {
        if is_runnable_state(task_ref(tid).state) { rq_enqueue_locked(tid); }
        request_resched();
    }
}
pub fn priority_of(tid: usize) -> u8 {
    if !valid_tid(tid) { return 255; }
    task(tid).prio
}
pub fn mcp_of(tid: usize) -> u8 {
    if !valid_tid(tid) { return 0; }
    task(tid).mcp
}
pub fn set_mcp(tid: usize, mcp: u8) -> bool {
    if !valid_tid(tid) { return false; }
    let _l = crate::sync::SCHED.lock();
    if task(tid).state == ST_UNUSED { return false; }
    task_mut(tid).mcp = mcp;
    true
}

pub fn set_scheduling_context(tid: usize, budget: u64, period: u64) {
    if !valid_tid(tid) { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = budget;
    t.sc_period = period;
    t.sc_remaining = budget;
    t.sc_period_end = if period == 0 { 0 } else { crate::clock::now() + period };
    t.sc_obj = 0;
    t.sc_refill_idx = 0;
}

fn bind_sc_refills(tid: usize, sc_id: u64, fallback_budget: u64, fallback_period: u64) {
    let (mut b, mut p) = (fallback_budget, fallback_period);
    let mut period_end = 0u64;
    if let Some((refills, n)) = crate::object::sc_refills(sc_id) {
        if n > 0 {
            // Head refill: rAmount is the available budget; rTime is when it
            // becomes ready (seL4 refill_t). The next refill is one period later.
            b = refills[0].1;
            p = fallback_period;
            let now = crate::clock::now();
            if refills[0].0 > now { period_end = refills[0].0; }
        }
    }
    // Round-robin (period == 0): budget is always ready.
    if p == 0 { b = fallback_budget; period_end = 0; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = b;
    t.sc_period = p;
    t.sc_remaining = b;
    t.sc_period_end = if p == 0 { 0 } else if period_end != 0 { period_end } else { crate::clock::now() + p };
    t.sc_obj = sc_id;
    t.sc_refill_idx = 0;
}

pub fn bind_tcb_sc(tcb_id: u64, sc_id: u64, tid: usize) -> bool {
    if !valid_tid(tid) { return false; }
    let (b, p) = match crate::object::sc_config(sc_id) { Some(v) => v, None => return false };
    if crate::object::tcb_config(tcb_id).is_none() { return false; }
    if !crate::object::sc_bind(sc_id, tid) { return false; }
    crate::object::tcb_set_tid(tcb_id, tid as i32);
    bind_sc_refills(tid, sc_id, b, p);
    true
}

pub fn bind_sc_refills_pub(tid: usize, sc_id: u64, budget: u64, period: u64) {
    if !valid_tid(tid) { return; }
    bind_sc_refills(tid, sc_id, budget, period);
}

pub fn unbind_sc_from_task(tid: usize) {
    if !valid_tid(tid) { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = 0; t.sc_period = 0; t.sc_remaining = 0; t.sc_period_end = 0;
    t.sc_obj = 0; t.sc_refill_idx = 0;
}

pub fn sc_tick(now: u64) -> bool {
    if !SCHED_ACTIVE.load(Ordering::Relaxed) { return false; }
    // seL4 MCS chargeBudget/endTimeslice: charge the elapsed tick to the
    // running scheduling context, replenish expired periods, and when a
    // sporadic SC's refill is exhausted either deliver a Timeout fault to a
    // valid timeout handler or postpone the thread until its next refill.
    let mut timeout: Option<(usize, u64)> = None;
    let mut need_resched = false;
    {
        let _l = crate::sync::SCHED.lock();
        for i in 0..task_count() {
            let t = task_mut(i);
            if t.state == ST_UNUSED { continue; }
            if t.sc_obj != 0 && crate::object::sc_live(t.sc_obj) {
                // The SC object's refill circular queue is the sole
                // authority (seL4 `sched_context_t`): advance due refills and
                // mirror the head into the scheduler cache each tick.
                if t.sc_period != 0 {
                    let _ = crate::object::sc_refill_advance(t.sc_obj, now);
                }
                if let Some((rtime, ramt)) = crate::object::sc_refill_head(t.sc_obj) {
                    t.sc_budget = ramt;
                    t.sc_remaining = ramt;
                    if t.sc_period != 0 {
                        let mut pe = if rtime > now { rtime } else { t.sc_period_end };
                        while pe <= now { pe = pe.saturating_add(t.sc_period.max(1)); }
                        t.sc_period_end = pe;
                    }
                }
            } else if t.sc_period != 0 {
                t.sc_remaining = t.sc_budget;
                let mut pe = t.sc_period_end;
                while pe <= now { pe += t.sc_period.max(1); }
                t.sc_period_end = pe;
            }
        }
        let c = cur();
        if c != 0 {
            let t = task_mut(c);
            t.ticks_run += 1;
            if t.sc_obj != 0 {
                crate::object::sc_charge_consumed(t.sc_obj, 1);
            }
            if t.sc_period == 0 && t.sc_obj != 0 && crate::object::sc_live(t.sc_obj) {
                // seL4 chargeBudget/endTimeslice for a round-robin SC
                // (period 0): charge the tick into the head/tail refill pair
                // and end the timeslice (SCHED_APPEND_CURRENT_TCB) once the
                // head refill has fewer than MIN_BUDGET ticks left (or, for
                // the boot SC whose budget is large, at the period boundary).
                let (head_amt, tail_amt) = crate::object::sc_round_robin_charge(t.sc_obj, 1);
                if head_amt < crate::abi::MIN_BUDGET_TICKS || t.sc_budget <= 1 {
                    // seL4 timerTick endTimeslice -> SCHED_APPEND_CURRENT_TCB.
                    rq_remove_locked(c);
                    rq_append_enqueue_locked(c);
                    need_resched = true;
                }
                let _ = tail_amt;
            }
            if t.sc_period != 0 {
                if t.sc_obj != 0 && crate::object::sc_live(t.sc_obj) {
                    // seL4 refill_budget_check: charge one tick into the SC's
                    // refill queue and decide from the head refill's
                    // sufficiency (not a separate counter) whether the
                    // timeslice ended.
                    let _ = crate::object::sc_refill_charge(t.sc_obj, 1, now, crate::abi::MIN_BUDGET_TICKS);
                    if let Some((_, amt)) = crate::object::sc_refill_head(t.sc_obj) {
                        t.sc_budget = amt;
                        t.sc_remaining = amt;
                    }
                } else if t.sc_remaining > 0 {
                    t.sc_remaining -= 1;
                }
                let exhausted = t.sc_obj == 0 || !crate::object::sc_live(t.sc_obj)
                    || !crate::object::sc_refill_sufficient(t.sc_obj);
                if exhausted {
                    need_resched = true;
                    // seL4 endTimeslice: Timeout fault only for sporadic SCs
                    // with a valid timeout handler, else postpone to refill.
                    let cap = task_timeout_cap(c);
                    if let crate::cap::ObjKind::Endpoint(_) = cap.kind() {
                        if cap.can_send() && (cap.can_grant() || cap.can_grant_reply()) {
                            let badge = if t.sc_obj != 0 { crate::object::sc_badge(t.sc_obj) } else { 0 };
                            timeout = Some((c, badge));
                        }
                    }
                }
            }
        }
    }
    if let Some((tid, badge)) = timeout {
        crate::syscall::timeout_fault_pub(tid, badge);
    }
    // seL4 awaken: any postponed runnable thread whose refill has become ready
    // is re-enqueued on its core's ready queue (it stays in RQ but was
    // skipped by pick_next while postponed; ensure it is present and unparked).
    {
        let _l = crate::sync::SCHED.lock();
        for i in 1..task_count() {
            let t = task_mut(i);
            if !is_runnable_state(t.state) || t.sc_obj == 0 || t.sc_period == 0 { continue; }
            if crate::object::sc_thread_pickable(t.sc_obj, now) {
                crate::sched::rq_enqueue_locked(i);
            }
        }
    }
    need_resched
}

pub fn yield_now() { request_resched(); }

pub fn detach_vspace(root: u64) {
    if root == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    for i in 0..task_count() {
        let t = task_mut(i);
        if t.cr3 == root { t.cr3 = 0; t.pcid = 0; }
    }
}

pub fn unmap_frame_everywhere(frame: u64) -> usize {
    let mut n = 0;
    for i in 0..task_count() {
        let t = task(i);
        if t.state == ST_DEAD || t.state == ST_UNUSED { continue; }
        if t.cr3 != 0 { n += crate::arch::unmap_frame(t.cr3, frame); }
    }
    let boot = crate::arch::read_space();
    if task(0).cr3 == 0 { n += crate::arch::unmap_frame(boot, frame); }
    n
}

/// Create a root task from an ELF image. Returns its tid.
pub fn spawn(image: &[u8]) -> Option<usize> {
    let (pml4, entry) = user::build(image)?;
    // seL4 root task: the TCB object exists before the thread is schedulable,
    // and the scheduler slot points directly at the TCB object's in-memory
    // tcb_t (no temporary PMM-backed Task copy).
    let tcb_id = crate::object::create(crate::object::ObjType::Tcb)?;
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let _ = crate::sched::bind_task_to_tcb_state(tid, tcb_id);
    let t = task_mut(tid);
    t.tcb_obj = tcb_id;
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = user::USER_STACK_TOP;
    if t.state == ST_UNUSED { t.state = ST_SUSPENDED; }
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let _ = create_task_cspace(tid);
    // Root task keeps the seL4 ipcBuffer vptr at IPC_BUF_VA (BootInfo.ipcBuffer).
    t.ipcbuf_phys = alloc_ipc_buffer(pml4);
    t.ipcbuf_va = if t.ipcbuf_phys != 0 { IPC_BUF_VA } else { 0 };
    crate::object::tcb_set_tid(tcb_id, tid as i32);
    crate::object::tcb_set_entry_stack(tcb_id, entry, user::USER_STACK_TOP);
    crate::object::tcb_set_ipcbuf_va(tcb_id, t.ipcbuf_va);
    Some(tid)
}

/// Make a suspended task runnable.
pub fn start_task(tid: usize) -> bool {
    if !valid_tid(tid) { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_SUSPENDED && t.state != ST_INACTIVE { return false; }
    t.state = ST_RUNNABLE;
    // seL4 restart(): unblock a sporadic SC before making the thread runnable.
    let sc = t.sc_obj;
    if sc != 0 && crate::object::sc_live(sc) {
        crate::object::sc_refill_unblock(sc, crate::clock::now());
    }
    rq_enqueue_locked(tid);
    request_resched();
    true
}

/// Bind a TCB object to a scheduler task slot (allocated on first use). The
/// TCB's embedded CNode slots provide the CSpace/VSpace/IPC buffer roots.
pub fn ensure_task_for_tcb(tcb_id: u64) -> Option<usize> {
    let bound = crate::object::tcb_bound_tid(tcb_id);
    if bound > 0 && (bound as usize) < task_count() { return Some(bound as usize); }
    let _l = crate::sync::SCHED.lock();
    // A live TCB object always owns its in-memory thread state; refuse to
    // create a detached scheduler slot when it does not (no standalone Task
    // fallback that could later be dereferenced as null on OOM).
    if crate::object::tcb_state_ptr(tcb_id).is_none() { return None; }
    let tid = alloc_task_slot_locked()?;
    // The scheduler slot for a TCB-bound thread IS the TCB object's own
    // in-memory thread state (no separate Task copy).
    let _ = crate::sched::bind_task_to_tcb_state(tid, tcb_id);
    let c_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_CTABLE);
    let v_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_VTABLE);
    let b_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_BUFFER);
    let t = task_mut(tid);
    t.tcb_obj = tcb_id;
    t.shared_vspace = true;
    t.root_cap = c_cap;
    if let ObjKind::CNode(id) = c_cap.kind() { t.cspace = id; t.cnode_tbl = crate::object::cnode_table(id).map(|tbl| tbl as *mut crate::cap::CapTable).unwrap_or(core::ptr::null_mut()); }
    if let ObjKind::VSpace(vs) = v_cap.kind() {
        if let Some(root) = crate::object::vspace_root(vs) {
            t.cr3 = root;
            t.pcid = crate::object::vspace_pcid(root);
        }
    }
    t.ipcbuf_cap = b_cap;
    let buf_va = crate::object::tcb_ipcbuf_va(tcb_id);
    t.ipcbuf_va = buf_va;
    if let ObjKind::Frame(fid) = b_cap.kind() {
        if let Some(phys) = crate::object::frame_info(fid) {
            t.ipcbuf_phys = phys + (buf_va & 0xfff);
        }
    }
    t.regs = crate::object::tcb_regs(tcb_id);
    t.tls_base = crate::object::tcb_tls_base(tcb_id);
    t.extra_gp = crate::object::tcb_extra_gp(tcb_id);
    {
        let (bk, bo, bb, cg, cgr, ic, pr, sr, lb, flt) = crate::object::tcb_blk(tcb_id);
        t.blk_kind = bk; t.blk_obj = bo; t.blk_badge = bb;
        t.blk_can_grant = cg; t.blk_can_grant_reply = cgr; t.blk_is_call = ic;
        t.pending_reply_obj = pr; t.saved_reply_obj = sr;
        t.last_badge = lb; t.faulting = flt;
    }
    let st = crate::object::tcb_state(tcb_id);
    if st != 0 { t.state = st; }
    let f = crate::object::tcb_fault(tcb_id);
    if f.ty != 0 { t.fault = f; }
    t.regs_valid = true;
    t.prio = crate::object::tcb_prio(tcb_id);
    t.mcp = crate::object::tcb_mcp(tcb_id);
    t.domain = crate::object::tcb_domain(tcb_id);
    t.fpu_disabled = (crate::object::tcb_flags(tcb_id) & TCB_FLAG_FPU_DISABLED) != 0;
    t.state = ST_SUSPENDED;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let fh = crate::object::tcb_slot(tcb_id, crate::object::TCB_FAULT_HANDLER);
    t.fault_cap = fh;
    // seL4 TCB fields that may have been set before Configure/SetSpace created
    // the task mirror: bound notification, timeout endpoint and scheduling
    // context (with its binding).
    t.timeout_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_TIMEOUT_HANDLER);
    t.bound_ntfn = crate::object::tcb_bound_ntfn(tcb_id);
    // seL4 TCB fields set before Configure/SetSpace: the bound VCPU (A67/B30)
    // and the stored EPT root (TCB_SetEPTRoot before VCPU_SetTCB).
    t.vcpu_obj = crate::object::tcb_vcpu(tcb_id).unwrap_or(0);
    let sc_id = crate::object::tcb_sc(tcb_id);
    if sc_id != 0 {
        t.sc_obj = sc_id;
        if let Some((b, p)) = crate::object::sc_config(sc_id) {
            bind_sc_refills(tid, sc_id, b, p);
        }
        let _ = crate::object::sc_bind(sc_id, tid);
    }
    crate::object::tcb_set_tid(tcb_id, tid as i32);
    Some(tid)
}
