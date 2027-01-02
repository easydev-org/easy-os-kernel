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

/// Reclaim a dead task's address space / IPC buffer (the thread state lives
/// in its TCB object and is released when the TCB is finalised).
fn reclaim_dead_task_locked(t: &mut Task) {
    if t.sched_queued { rq_remove_locked(t as *mut Task as usize); }
    if !t.shared_vspace && t.cr3 != 0 { paging::free_user_space(t.cr3); }
    free_ipc_buffer(t);
    t.cr3 = 0;
    t.pcid = 0;
    t.shared_vspace = false;
}

/// Allocate and map a per-thread IPC buffer page at `va` in `root`.
pub fn alloc_ipc_buffer_at(root: u64, va: u64) -> u64 {
    if root == 0 { return 0; }
    let phys = match crate::pmm::alloc_frame() { Some(p) => p, None => return 0 };
    unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(phys) as *mut u8, 0, crate::pmm::FRAME_SIZE) };
    crate::arch::map_page(root, va, phys,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER);
    phys
}
/// Per-task IPC buffer VA: each task owns a distinct page so several tasks
/// sharing a VSpace (shared_vspace=true, e.g. TCBs bound to user-created
/// CNodes/VSpaces) never overwrite each other's IPC buffer mapping (B22).
pub fn ipc_buffer_va_for(tid: usize) -> u64 {
    // Handles are TCB state pointers (not dense indices): derive the slot from
    // the TCB object id, masking to the per-VSpace IPC window (256 pages).
    IPC_BUF_VA + (((tid as u64) >> 12) & 0xff) * 4096
}
pub fn alloc_ipc_buffer_for(root: u64, tid: usize) -> u64 {
    alloc_ipc_buffer_at(root, ipc_buffer_va_for(tid))
}
pub fn alloc_ipc_buffer(root: u64) -> u64 { alloc_ipc_buffer_at(root, IPC_BUF_VA) }
/// IPC buffer VA for a task the kernel creates itself: the easyos extension
/// chooses `IPC_BUF_VA + tid*4096`; strict seL4 mode assigns no VA (the task
/// configures its buffer with `TCB_SetIPCBuffer`, as seL4 requires).
pub fn kernel_ipc_buffer_va(tid: usize) -> Option<u64> {
    crate::extension::ipc_buffer::auto_va(tid, IPC_BUF_VA)
}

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
    let tid = crate::sched::tcb_task_handle(tcb_id)?;
    let t = task_mut(tid);
    t.tcb_obj = tcb_id;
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
    if let Some(ipc_va) = kernel_ipc_buffer_va(tid) {
        t.ipcbuf_phys = alloc_ipc_buffer_at(root, ipc_va);
        t.ipcbuf_va = if t.ipcbuf_phys != 0 { ipc_va } else { 0 };
    }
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

fn bind_sc_refills(tid: usize, sc_id: u64, fallback_budget: u64, fallback_period: u64) {
    let _ = (fallback_budget, fallback_period);
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.set_sc(sc_id);
    // Keep the SC's `tcb` binding field coherent (seL4 schedContext_bindTCB).
    if sc_id != 0 { let _ = crate::object::sc_bind(sc_id, tid); }
}

pub fn bind_tcb_sc(tcb_id: u64, sc_id: u64, tid: usize) -> bool {
    if !valid_tid(tid) { return false; }
    let (b, p) = match crate::object::sc_config(sc_id) { Some(v) => v, None => return false };
    if crate::object::tcb_config(tcb_id).is_none() { return false; }
    if !crate::object::sc_bind(sc_id, tid) { return false; }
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
    t.set_sc(0);
}

/// Timer-IRQ entry MCS accounting (seL4 `handleInterruptEntry` MCS part):
/// `updateTimestamp()` then `checkBudget()`; when the budget is exhausted
/// `chargeBudget(ksConsumed, true)` delivers the Timeout fault (or postpones
/// the thread), exactly like seL4 `chargeBudget` + `endTimeslice`.
/// Returns true when the caller must reschedule.
pub fn sc_tick(_now: u64) -> bool {
    if !SCHED_ACTIVE.load(Ordering::Relaxed) { return false; }
    crate::sched::mcs::timer_check()
}

pub fn yield_now() { request_resched(); }

pub fn detach_vspace(root: u64) {
    if root == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    for i in all_tids() {
        let t = task_mut(i);
        if t.cr3 == root { t.cr3 = 0; t.pcid = 0; }
    }
}

pub fn unmap_frame_everywhere(frame: u64) -> usize {
    let mut n = 0;
    for i in all_tids() {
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
    let tid = crate::sched::tcb_task_handle(tcb_id)?;
    let t = task_mut(tid);
    t.tcb_obj = tcb_id;
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = user::USER_STACK_TOP;
    t.state = ST_SUSPENDED;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let _ = create_task_cspace(tid);
    // Root task keeps the seL4 ipcBuffer vptr at IPC_BUF_VA (BootInfo.ipcBuffer).
    // The easyos extension chooses IPC_BUF_VA itself for the root task (the
    // BootInfo contract fixes it); strict seL4 mode assigns no VA.
    if crate::extension::ipc_buffer::root_va_enabled() {
        t.ipcbuf_phys = alloc_ipc_buffer(pml4);
        t.ipcbuf_va = if t.ipcbuf_phys != 0 { IPC_BUF_VA } else { 0 };
    }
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

/// Thread handle for a TCB object (seL4 `tcb_t*`): the state already lives in
/// the TCB object's own untyped memory, so the handle is its in-memory state
/// pointer. Does not mirror TCB fields: it IS the thread state.
pub fn ensure_task_for_tcb(tcb_id: u64) -> Option<usize> {
    crate::sched::tcb_task_handle(tcb_id)
}
