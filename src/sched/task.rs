//! Task lifecycle: spawn, wait, exit, park/unpark, threads and caps.

#![allow(unused_imports)]
use super::*;
use crate::error::{ERR_PEER_DIED, ERR_REVOKED, ERR_TIMEOUT};

pub const BLK_NOTIFY: u8 = 5;
pub const BLK_PARK: u8 = 7; // blocked in thread::park()

/// Spawn a child of `parent` from an ELF image. Returns the new tid.
pub fn spawn_child(parent: usize, image: &[u8]) -> Option<usize> {
    let tid = spawn_opts_parent(parent, image, true)?;
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).parent = parent as i16;
    }
    Some(tid)
}

/// Like `spawn_child` but the child is left SUSPENDED (STOPPED), and — crucially —
/// linked to its spawner so a later `wait()`/`exit_with` pairs correctly. The
/// plain `spawn_suspended` path does NOT set `parent`, so a suspended-spawned task
/// could never be waited on; init and the name registry rely on this.
pub fn spawn_child_suspended(parent: usize, image: &[u8]) -> Option<usize> {
    let tid = spawn_opts_parent(parent, image, false)?;
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).parent = parent as i16;
    }
    Some(tid)
}

/// Exit the current task with `code`, wake a waiting parent, reschedule.
pub fn exit_with(code: i64) -> ! {
    let c = cur_tid();
    {
        let _l = crate::sync::sched_lock();
        if c != 0 {
            // `c` is RUNNING (we are it): on no endpoint queue, so skip the
            // all-endpoints scan (it would mutate other cores' endpoint queues
            // under this core's lock). Still revoke any REPLY CAPABILITY we hold
            // for an unanswered caller (seL4 reply-cap revocation), and cancel
            // our own outstanding call if we were waiting for a reply.
            task_mut(c).exit_code = code;
            let orphan = task(c).pending_reply_to;
            task_mut(c).pending_reply_to = -1;
            task_mut(c).pending_reply_ep = 0;
            if orphan >= 0 {
                let caller = orphan as usize;
                let ct = task_mut(caller);
                if ct.call_server == c as i16 { ct.call_server = -1; }
                if ct.state == ST_BLOCKED && ct.blk_kind == BLK_REPLY {
                    ct.result = ERR_PEER_DIED;
                    ct.blk_kind = 0;
                    ct.state = ST_RUNNABLE;
                    rq_enqueue_locked(caller);
                }
            }
            let srv = task(c).call_server;
            task_mut(c).call_server = -1;
            if srv >= 0 && (srv as usize) < MAX_TASKS {
                let st = task_mut(srv as usize);
                if st.pending_reply_to == c as i16 {
                    st.pending_reply_to = -1;
                    st.pending_reply_ep = 0;
                }
            }
            task_mut(c).state = ST_DEAD;
            // seL4 finalise: release Tcb/SC/Notification object back-pointers to
            // this dead slot before the slot can be reclaimed and reused.
            crate::object::release_task_objects(c);
            // Kill descendants: a zone manager exiting takes its zone subtree with
            // it (no orphan services surviving a dead manager).
            crate::sched::kill_descendants_locked(c);
            let p = task(c).parent;
            if p >= 0 {
                let pt = task_mut(p as usize);
                crate::sched::record_exit_locked(p, c, code);
                if pt.state == ST_BLOCKED && pt.blk_kind == BLK_WAIT {
                    pt.result = code as u64;
                    pt.state = ST_RUNNABLE;
                    rq_enqueue_locked(p as usize);
                }
            }
        }
    }
    schedule();
    loop { crate::arch::idle_halt(); }
}

pub const BLK_WAIT: u8 = 3;
pub const BLK_SLEEP: u8 = 4;
pub const BLK_REPLY: u8 = 6; // blocked in a Call() awaiting its REPLY capability to be used

/// Block until child `tid` exits; returns its exit code as a u64 (or an
/// ERR_* tagged error when the tid is invalid).
pub fn wait(tid: usize) -> u64 {
    if tid == 0 || tid >= MAX_TASKS {
        return crate::error::ERR_FAILED_LOOKUP;
    }
    // If the child has already exited (slot DEAD/UNUSED), collect its pending
    // exit record (survives slot recycling) or the slot exit code. Only consult
    // the record while the slot is not running a live task: a recycled tid may
    // belong to a different live task now.
    let me = cur();
    {
        let _l = crate::sync::SCHED.lock();
        let st = task(tid).state;
        if st == ST_DEAD || st == ST_UNUSED {
            // Collect under the lock so the child cannot be recycled between
            // the state check and the exit-code read.
            let code = match crate::sched::take_exit(me, tid) {
                Some(c) => c,
                None => task(tid).exit_code,
            };
            return code as u64;
        }
        let t = task_mut(me);
        t.blk_kind = BLK_WAIT;
        t.state = ST_BLOCKED;
        // Close the cross-core check-then-sleep window: the child may have
        // exited on another core in the gap between the state check above and
        // setting BLK_WAIT here. In that case the exiting core saw the parent
        // as RUNNABLE and did not wake it; re-check now and unblock immediately.
        let st2 = task(tid).state;
        if st2 == ST_DEAD || st2 == ST_UNUSED || crate::sched::has_exit_record(me, tid) {
            let code = match crate::sched::take_exit(me, tid) {
                Some(c) => c,
                None => task(tid).exit_code,
            };
            let t = task_mut(me);
            t.blk_kind = 0;
            t.state = ST_RUNNABLE;
            return code as u64;
        }
    }
    schedule();
    task(me).result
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
        // returns ERR_TIMEOUT instead of blocking forever. This covers the
        // case where a server is wedged (alive but not replying) or a caller was
        // queued on an endpoint whose server is gone but not yet reclaimed.
        if t.state == ST_BLOCKED && t.blk_kind == BLK_REPLY && t.call_deadline != 0 && now >= t.call_deadline {
            t.call_deadline = 0;
            // seL4 MCS timeout endpoint: deliver a Timeout fault and leave the
            // task parked in BLK_REPLY until its handler replies. If nobody is
            // waiting on the endpoint, fall back to the normal timeout return.
            if t.timeout_ep != 0 && crate::sched::route_timeout_fault_locked(i) {
                continue;
            }
            t.result = ERR_TIMEOUT;
            t.blk_kind = 0;
            // Reply-cap model: revoke the server's outstanding reply capability
            // for this call (if it already received the request) so a late
            // SYS_REPLY cannot deliver into this now-runnable caller. If the
            // request is still queued on the send endpoint, dequeue it.
            let srv = t.call_server;
            t.call_server = -1;
            if srv >= 0 && (srv as usize) < MAX_TASKS {
                let st = task_mut(srv as usize);
                if st.pending_reply_to == i as i16 {
                    st.pending_reply_to = -1;
                    st.pending_reply_ep = 0;
                    st.pending_reply_seq = 0;
                }
                // If the server was holding this caller's donated SC for the
                // timed-out Call, reclaim it back to the caller (otherwise the
                // SC is lost: the server won't reply and the caller runs with
                // no scheduling context while the server keeps it).
                if st.sc_donated_from == i as i16 {
                    let _ = return_donated_sc_locked(srv as usize);
                }
            }
            let se = t.queued_send_ep;
            if se != NO_EP {
                 if let Some(q) = epq_at(se as usize) { q.senders.remove(i); }
                t.queued_send_ep = NO_EP;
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
/// Allocate a free task slot (caller MUST hold SCHED). Picks the first ST_UNUSED
/// slot; if the table is full, reaps one ST_DEAD slot inline (the idle reclaim
/// path is not reached in busy spawn/wait or TCB_CREATE loops, so dead slots
/// would otherwise pile up and exhaust the 64-slot table). Shared by every task
/// creation path (spawn, thread_create, create_task_in_space,
/// spawn_from_segments) so TCB_CREATE behaves like spawn under slot pressure.
fn alloc_task_slot_locked() -> Option<usize> {
    for i in 1..MAX_TASKS {
        if task(i).state == ST_UNUSED {
            // A freshly allocated tid must not inherit an uncollected exit
            // record from a previous occupant.
            crate::sched::clear_exit_for_child(i);
            return Some(i);
        }
    }
    let active = paging::read_cr3();
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        // Shared-VSpace DEAD tasks (thread_create) can be reclaimed immediately:
        // their cr3 belongs to the parent VSpace and is not freed, and it often
        // equals the active root so a cr3 != active test would never match.
        let reclaimable = t.state == ST_DEAD && t.cr3 != 0
            && (t.shared_vspace || t.cr3 != active);
        if reclaimable {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            if t.tcb_obj == 0 { free_kstack(t.kstack_phys); }
            crate::sched::clear_exit_for_child(i);
            crate::sched::reset_task_slot(t);
            return Some(i);
        }
    }
    None
}

pub fn thread_create(parent: usize, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    let _l = crate::sync::SCHED.lock();
    let parent_cr3 = task(parent).cr3;
    let _parent_pcid = task(parent).pcid;
    if parent_cr3 == 0 { return None; }
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = parent_cr3;        // SHARE the address space
    t.pcid = crate::object::vspace_pcid(parent_cr3); // same PCID (ASID belongs to the VSpace)
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    t.start_arg = arg;
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; return None; }
    };
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
    rq_enqueue_locked(tid);
    Some(tid)
}

/// Create a user task running in an EXISTING page-table root (`root`, from a
/// VSpace cap) — the seL4 TCB+VSpace model: a user-space loader builds the
/// VSpace from Frames, then creates a TCB bound to it. The task starts
/// SUSPENDED (the caller wires caps / trap frame / handler, then TCB.Resume).
pub fn create_task_in_space(parent: usize, root: u64, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    if root == 0 { return None; }
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = root;
    t.pcid = crate::object::vspace_pcid(root);
    // The VSpace is owned by the caller (server) that created it via OBJ_CREATE;
    // the TCB only runs in it. Task exit must NOT free the page tables — the
    // VSpace cap holder destroys the VSpace explicitly (seL4: TCB does not own
    // VSpace).
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    t.start_arg = arg;
    t.state = ST_SUSPENDED;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; return None; }
    };
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
    // Make the read-only clock page available in the task's VSpace (idempotent;
    // a VSpace created by a server via OBJ_CREATE does not get it automatically).
    crate::clock::map_into(root);
    Some(tid)
}

/// Create a user task from a configured TCB object (seL4 TCB_Configure +
/// TCB_Resume model): the TCB object supplies entry/stack, the caller supplies
/// the VSpace root and the initial arg; the task starts SUSPENDED and runs on
/// the TCB object's untyped-backed kernel stack (the temporary PMM stack is
/// released). Returns the tid, or None.
pub fn create_task_with_tcb(parent: usize, tcb_id: u64, root: u64, arg: u64) -> Option<usize> {
    let (entry, stack) = crate::object::tcb_config(tcb_id)?;
    if entry == 0 || stack == 0 { return None; }
    let tid = create_task_in_space(parent, root, entry, stack, arg)?;
    let kphys = crate::object::tcb_kstack(tcb_id);
    if kphys != 0 {
        let old_phys = task(tid).kstack_phys;
        crate::sched::init_task_kstack_on(tid, kphys);
        if old_phys != 0 && old_phys != kphys { crate::sched::free_kstack_pub(old_phys); }
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).tcb_obj = tcb_id;
    }
    Some(tid)
}

/// Set a task's user TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp),
/// loaded on every context switch into that task.
pub fn set_tls_base(tid: usize, base: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let p = task(tid).pref_cpu as usize;
    if p < crate::sched::MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = crate::sched::remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).tls_base = base;
}

/// Switch a task's address space to another VSpace root (page-table root).
pub fn set_task_space(tid: usize, root: u64) {
    if tid == 0 || tid >= MAX_TASKS || root == 0 { return; }
    let p = task(tid).pref_cpu as usize;
    if p < crate::sched::MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = crate::sched::remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.cr3 = root;
    t.pcid = crate::object::vspace_pcid(root);
    // Externally-owned VSpace: the task does not free it on exit.
    t.shared_vspace = true;
    crate::clock::map_into(root);
}

/// Copy the parent's Root capability into a freshly created task's table.
/// Kernel-root invocation methods are authorized by this capability only; a
/// child task gets it if and only if its creator holds it (seL4: no ambient
/// authority). The capability instance keeps the parent's global `id`, so a
/// revoke on the parent's Root cap removes it in every descendant too.
pub const ROOT_CAP_SLOT: usize = 1;

pub(crate) fn inherit_root_cap(t: &mut Task, parent: usize) {
    if parent == 0 || parent >= MAX_TASKS { return; }
    if let Some(c) = task(parent).caps.find_root() {
        let _ = t.caps.mint_at(ROOT_CAP_SLOT, ObjKind::Root, c.rights, c.badge, c.id);
    }
}

pub fn spawn_from_segments(parent: usize, entry: u64, stack_top: u64, segs: &[Seg]) -> Option<usize> {
    let pml4 = crate::user::build_from_segments(segs, stack_top)?;
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = stack_top;
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    // Kernel stack is carved from PMM (untyped-managed memory) at creation.
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; paging::free_user_space(pml4); return None; }
    };
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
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

fn spawn_opts(image: &[u8], run: bool) -> Option<usize> { spawn_opts_parent(0, image, run) }
fn spawn_opts_parent(parent: usize, image: &[u8], run: bool) -> Option<usize> {
    let (pml4, entry) = user::build(image)?;
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = user::USER_STACK_TOP;
    t.state = if run { ST_RUNNABLE } else { ST_SUSPENDED };
    t.blk_kind = 0;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    // Kernel stack carved from PMM (untyped-managed memory) at creation, so a
    // task consumes real memory rather than a slot in a pre-committed array.
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; paging::free_user_space(pml4); return None; }
    };
    init_task_kstack(t, kphys, ktop);
    // Every task gets a READ-only capability to the shared clock page.
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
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

/// Grant a capability at an explicit slot (boot/ABI-fixed slots).
pub fn give_cap_at(tid: usize, slot: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    if task_mut(tid).caps.mint_at(slot, kind, rights, badge, 0) { Some(slot) } else { None }
}

/// Map a kernel-owned physical frame into task `tid`'s address space at `va`
/// read-only user-accessible (used for the read-only bootinfo page).
pub fn map_ro_page(tid: usize, va: u64, frame_pa: u64) {
    let cr3 = task(tid).cr3;
    if cr3 != 0 {
        crate::arch::map_page(cr3, va, frame_pa, crate::arch::map::READ | crate::arch::map::USER | crate::arch::map::EXEC);
    }
}

/// The address space root (PML4/satp root) of a task.
pub fn task_space_root(tid: usize) -> u64 { task(tid).cr3 }

/// Spawn a task that RUNS UNDER a user-minted TCB + SchedContext object: it records
/// the retyped TCB object id (tcb_obj) and adopts the retyped SC's budget/period as
/// its live MCS scheduling context — so the executing task is governed by the
/// retype-minted objects, not merely bound to them as metadata.
pub fn spawn_with_tcb(image: &[u8], tcb_id: u64, sc_id: u64) -> Option<usize> {
    let tid = spawn(image)?;
    // A retyped TCB object owns its kernel stack (carved from the untyped):
    // adopt it so the task runs on the object's stack instead of the PMM stack
    // that spawn() allocated, then release the PMM stack.
    let kphys = crate::object::tcb_kstack(tcb_id);
    if kphys != 0 {
        let old_phys = task(tid).kstack_phys;
        crate::sched::init_task_kstack_on(tid, kphys);
        if old_phys != 0 && old_phys != kphys {
            // old PMM stack is no longer used; free it
            crate::sched::free_kstack_pub(old_phys);
        }
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    let (budget, period) = match crate::object::sc_config(sc_id) {
        Some(v) => v,
        None => return Some(tid),
    };
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).tcb_obj = tcb_id;
    }
    if crate::object::sc_bind(sc_id, tid) {
        bind_sc_refills(tid, sc_id, budget, period);
    } else {
        set_scheduling_context(tid, budget, period);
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
    let p = task(tid).pref_cpu as usize;
    if p < crate::sched::MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = crate::sched::remote_stall(Some(p));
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

/// seL4 MCP of a task (maximum controlled priority: the highest priority,
/// smallest number, it may assign to others).
pub fn mcp_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS { return 255; }
    task(tid).mcp
}

/// Set a task's MCP (seL4 TCB_SetMCPriority). Clamped so it cannot exceed its
/// own priority (a task may not control priorities higher than its own) unless
/// it is the root/init-style caller with an explicit cap; here: new_mcp may be
/// anything <= 255, callers check rights.
pub fn set_mcp(tid: usize, mcp: u8) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    if task(tid).state == ST_UNUSED { return false; }
    task_mut(tid).mcp = mcp;
    true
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
    t.sc_obj = 0;
    t.sc_refill_idx = 0;
}

/// Bind task `tid` to SchedContext object `sc_id`: installs refill 0 as the
/// active budget/period and remembers the SC object so replenishment cycles
/// through its whole refill list.
fn bind_sc_refills(tid: usize, sc_id: u64, fallback_budget: u64, fallback_period: u64) {
    let (mut b, mut p) = (fallback_budget, fallback_period);
    if let Some((refills, n)) = crate::object::sc_refills(sc_id) {
        if n > 0 { b = refills[0].0; p = refills[0].1; }
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = b;
    t.sc_period = p;
    t.sc_remaining = b;
    t.sc_period_end = if p == 0 { 0 } else { crate::clock::now() + p };
    t.sc_obj = sc_id;
    t.sc_refill_idx = 0;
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
    // seL4 SchedContext_Bind: one SC per thread; rebinding to the same task is
    // idempotent, binding an SC already held by another task is refused.
    if !crate::object::sc_bind(sc_id, tid) {
        return false;
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    bind_sc_refills(tid, sc_id, b, p);
    true
}

/// Public entry to install an SC object's refill list on a task (SC_M_BIND).
pub fn bind_sc_refills_pub(tid: usize, sc_id: u64, budget: u64, period: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    bind_sc_refills(tid, sc_id, budget, period);
}

/// Clear the scheduling context of `tid` (called when its SC object is deleted).
pub fn unbind_sc_from_task(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = 0;
    t.sc_period = 0;
    t.sc_remaining = 0;
    t.sc_period_end = 0;
    t.sc_obj = 0;
    t.sc_refill_idx = 0;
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
    // 1. Replenish any task whose period has elapsed. When the task is bound
    // to a SchedContext object with a multi-entry refill list, advance to the
    // next refill entry (seL4 MCS refill list) instead of repeating one window.
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.sc_period != 0 && t.state != ST_UNUSED && now >= t.sc_period_end {
            let mut cycle = false;
            if t.sc_obj != 0 && crate::object::sc_live(t.sc_obj) {
                if let Some((refills, n)) = crate::object::sc_refills(t.sc_obj) {
                    if n > 1 {
                        let cur = (t.sc_refill_idx as usize) % n;
                        let nxt = (cur + 1) % n;
                        t.sc_refill_idx = nxt as u8;
                        t.sc_budget = refills[nxt].0;
                        t.sc_period = refills[nxt].1;
                        cycle = true;
                    }
                }
            }
            // refill budget and advance the period window
            t.sc_remaining = t.sc_budget;
            // advance period_end past `now` in whole periods
            let mut pe = t.sc_period_end;
            while pe <= now {
                pe += t.sc_period;
            }
            t.sc_period_end = pe;
            let _ = cycle;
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
    // aarch64: map_page no longer flushes per page (bulk maps are huge), so flush
    // once for the whole region here. x86 flushes per page via invlpg in map_page, so
    // a bulk reload here would clobber its PCID-tagged space mid-operation.
    // Flush once for the whole region (map_page no longer flushes per page).
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    crate::arch::tlb_flush_all();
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
    map_frame_into_rights(tid, id, Rights(Rights::READ.0 | Rights::WRITE.0))
}

/// Map a Frame into the caller's VSpace with permissions bounded by the Frame
/// cap's own rights (seL4 Page_Map): READ only when the cap has READ, WRITE
/// only when the cap has WRITE. Previously FRAME_MAP always mapped writable,
/// amplifying a read-only Frame cap into a writable mapping.
pub fn map_frame_into_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let phys = crate::object::frame_info(id)?;
    let size = crate::object::frame_size(id);
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Unique, size-aligned VA per live FRAME_MAP. Frame objects are far more
    // numerous than a fixed 256-slot id-modulo window (a linuxserver maps
    // hundreds of guest pages at once), so a colliding slot would silently
    // remap the VA to a DIFFERENT Frame: writes through a cached fva would
    // corrupt the other frame (e.g. trap-frame page clobbered with code bytes)
    // and the replaced frame would lose a mapping ref. Scan the window for a
    // free VA, reusing the VA when it already maps this same Frame (idempotent
    // re-map). FRAME_UNMAP clears the PTE, which frees the slot again.
    let (base, stride, slots) = match size {
        0x20_0000 => (crate::arch::frame_va_base_2m(), 0x20_0000u64, 512u64),
        0x4000_0000 => (crate::arch::frame_va_base_1g(), 0x4000_0000u64, 16u64),
        _ => (crate::arch::shared_va_base() + 0x80 * crate::arch::shared_va_stride(),
              crate::arch::shared_va_stride(), 16384u64),
    };
    let start = (id % slots) as u64;
    let mut chosen = None;
    for k in 0..slots {
        let va = base + ((start + k) % slots) * stride;
        let existing = crate::arch::probe_mapped_size(cr3, va);
        if existing == 0 {
            chosen = Some(va);
            break;
        }
        if existing == size
            && crate::arch::probe_paddr(cr3, va).map(|p| p & !0xfff) == Some(phys & !0xfff)
        {
            chosen = Some(va);
            break;
        }
    }
    let va = chosen?;
    // A Frame mapped into a task via FRAME_MAP is a live mapping too: count it so
    // destroying the Frame cap defers the physical free until FRAME_UNMAP.
    let mut perms = 0u64;
    if rights.contains(Rights::READ) { perms |= crate::arch::map::READ; }
    if rights.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
    if perms == 0 { return None; }
    if crate::object::vspace_map_frame_into_root_rights(cr3, id, va, size, perms) {
        Some(va)
    } else {
        None
    }
}

/// Map a shared page with the given rights (W only if `rights` contains WRITE).
/// The caller must have verified the cap grants at least READ.
pub fn map_shared_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let frame = crate::object::shared_frame(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Unique per-object slot so re-mapping yields the same VA and two live
    // SharedPages never collide. FRAME_MAP's 4 KiB window uses slots
    // 0x80..0x1080 (shared_va_base + 0x80*stride .. 4096 slots), so shared-page
    // slots start at 0x2000 to stay disjoint from it.
    let slot = crate::object::shared_va_slot(id)? as u64;
    let va = crate::arch::shared_va_base() + (0x2000 + slot) * crate::arch::shared_va_stride();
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

/// A VSpace object was destroyed: clear `cr3` of every task that still
/// referenced its root. Without this a task's stale cr3 points at freed (and
/// possibly reused) page-table frames; any later walk of that task's space
/// (unmap_frame_everywhere, context switch) would dereference garbage (latent
/// page-table reuse/UAF path). The task keeps running in an empty address
/// space and faults on its next user access, matching seL4's "deleting a
/// VSpace invalidates it for every TCB using it".
pub fn detach_vspace(root: u64) {
    if root == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.cr3 == root {
            t.cr3 = 0;
            t.pcid = 0;
        }
    }
}

/// Unmap `frame` from every task's address space. Returns total mappings cleared.
/// Called by object::destroy BEFORE the frame is freed, so no task is left
/// holding a dangling mapping to memory about to be returned to the PMM.
pub fn unmap_frame_everywhere(frame: u64) -> usize {
    let mut n = 0;
    for i in 0..MAX_TASKS {
        let t = task(i);
        // A DEAD/UNUSED task never runs again: its cr3 may already point at a
        // VSpace whose page tables were freed (CNode_Delete on the server-held
        // VSpace cap), so walking it here would dereference reclaimed pages.
        if t.state == ST_DEAD || t.state == ST_UNUSED { continue; }
        let cr3 = t.cr3;
        if cr3 != 0 {
            n += crate::arch::unmap_frame(cr3, frame);
        }
    }
    // The active address space may be the boot/idle one (task 0 with cr3 0).
    let boot = crate::arch::read_space();
    if task(0).cr3 == 0 {
        n += crate::arch::unmap_frame(boot, frame);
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
        crate::sched::reset_task_slot(t);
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

