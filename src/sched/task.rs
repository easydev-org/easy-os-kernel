//! Task lifecycle helpers (seL4 model).

#![allow(unused_imports)]
use super::*;
use crate::abi::*;
use crate::cap::{ObjKind, Rights};

pub const BLK_WAIT: u8 = 3;
pub const BLK_SLEEP: u8 = 4;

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
    for i in 1..MAX_TASKS {
        if task(i).state == ST_UNUSED { return Some(i); }
    }
    let active = paging::read_cr3() & !0xfff;
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        let reclaimable = t.state == ST_DEAD && t.cr3 != 0
            && (t.shared_vspace || (t.cr3 & !0xfff) != active);
        if reclaimable {
            if !t.shared_vspace { paging::free_user_space(t.cr3); }
            if t.tcb_obj == 0 { free_kstack(t.kstack_phys); }
            reset_task_slot(i, t);
            return Some(i);
        }
    }
    None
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
pub fn alloc_ipc_buffer(root: u64) -> u64 { alloc_ipc_buffer_at(root, IPC_BUF_VA) }

pub fn free_ipc_buffer(t: &mut Task) {
    let p = t.ipcbuf_phys;
    if p == 0 { return; }
    t.ipcbuf_phys = 0;
    if !t.shared_vspace { crate::pmm::free_frame(p); }
}

/// Per-task CSpace root CNode: fixed size, 4096 slots (root CNode size bits 12).
pub fn create_task_cspace(tid: usize) -> Option<u64> {
    if tid == 0 || tid >= MAX_TASKS { return None; }
    let cn = crate::object::create(crate::object::ObjType::CNode)?;
    if let Some(t) = crate::object::cnode_table(cn) {
        if !t.init(ROOT_CNODE_SIZE_BITS as u8) { let _ = crate::object::destroy(cn); return None; }
    }
    task_mut(tid).cspace = cn;
    task_mut(tid).root_cap = Cap::cnode(cn, ROOT_CNODE_SIZE_BITS as u8, 0, (64 - ROOT_CNODE_SIZE_BITS) as u8);
    Some(cn)
}

pub fn task_cspace_of(tid: usize) -> Option<u64> {
    if tid == 0 || tid >= MAX_TASKS { return None; }
    let cs = task(tid).cspace;
    if cs != 0 { Some(cs) } else { None }
}

pub fn set_task_cspace_existing(tid: usize, cnode_id: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    task_mut(tid).cspace = cnode_id;
    task_mut(tid).root_cap = Cap::cnode(cnode_id, ROOT_CNODE_SIZE_BITS as u8, 0, (64 - ROOT_CNODE_SIZE_BITS) as u8);
}

pub fn set_task_cspace(tid: usize, cnode_id: u64, cap: Cap) -> bool {
    if tid == 0 || tid >= MAX_TASKS || cnode_id == 0 { return false; }
    if crate::object::cnode_table(cnode_id).is_none() { return false; }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).cspace = cnode_id;
    task_mut(tid).root_cap = cap;
    true
}

/// Grant a capability at an explicit slot in the task's CSpace root.
pub fn give_cap_at(tid: usize, slot: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    let t = task_mut(tid);
    if t.caps.capacity() == 0 { let _ = t.caps.init(ROOT_CNODE_SIZE_BITS as u8); }
    if task_caps_mut(tid).mint_at(slot, kind, rights, badge, 0) { Some(slot) } else { None }
}

pub fn give_cap(tid: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    let t = task_mut(tid);
    if t.caps.capacity() == 0 { let _ = t.caps.init(ROOT_CNODE_SIZE_BITS as u8); }
    let root = task_caps_mut(tid);
    let slot = root.first_free()?;
    if root.mint_at(slot, kind, rights, badge, 0) { Some(slot) } else { None }
}

/// Place a capability (with its full CNode/guard data) into a task slot.
pub fn give_cap_raw(tid: usize, slot: usize, cap: Cap) -> bool {
    let t = task_mut(tid);
    if t.caps.capacity() == 0 { let _ = t.caps.init(ROOT_CNODE_SIZE_BITS as u8); }
    task_caps_mut(tid).insert(slot, cap)
}

/// Create a user task running in a page-table root `root`. Starts suspended.
pub fn create_task_in_space(parent: usize, root: u64, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    if root == 0 { return None; }
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = root;
    t.pcid = crate::object::vspace_pcid(root);
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    t.start_arg = arg;
    t.state = ST_SUSPENDED;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; return None; }
    };
    init_task_kstack(t, kphys, ktop);
    let _ = create_task_cspace(tid);
    crate::clock::map_into(root);
    t.ipcbuf_phys = alloc_ipc_buffer(root);
    t.ipcbuf_va = if t.ipcbuf_phys != 0 { IPC_BUF_VA } else { 0 };
    Some(tid)
}

pub fn set_tls_base(tid: usize, base: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).tls_base = base;
}

pub fn get_tls_base(tid: usize) -> Option<u64> {
    if tid == 0 || tid >= MAX_TASKS { return None; }
    Some(task(tid).tls_base)
}

pub fn task_space_root(tid: usize) -> u64 { task(tid).cr3 }

pub fn set_priority(tid: usize, prio: u8) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).prio = prio;
}
pub fn priority_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS { return 255; }
    task(tid).prio
}
pub fn mcp_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS { return 0; }
    task(tid).mcp
}
pub fn set_mcp(tid: usize, mcp: u8) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    if task(tid).state == ST_UNUSED { return false; }
    task_mut(tid).mcp = mcp;
    true
}

pub fn set_scheduling_context(tid: usize, budget: u64, period: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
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

pub fn bind_tcb_sc(tcb_id: u64, sc_id: u64, tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let (b, p) = match crate::object::sc_config(sc_id) { Some(v) => v, None => return false };
    if crate::object::tcb_config(tcb_id).is_none() { return false; }
    if !crate::object::sc_bind(sc_id, tid) { return false; }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    bind_sc_refills(tid, sc_id, b, p);
    true
}

pub fn bind_sc_refills_pub(tid: usize, sc_id: u64, budget: u64, period: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    bind_sc_refills(tid, sc_id, budget, period);
}

pub fn unbind_sc_from_task(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = 0; t.sc_period = 0; t.sc_remaining = 0; t.sc_period_end = 0;
    t.sc_obj = 0; t.sc_refill_idx = 0;
}

pub fn sc_remaining_of(tid: usize) -> u64 {
    if tid == 0 || tid >= MAX_TASKS { return 0; }
    task(tid).sc_remaining
}
pub fn ticks_run_of(tid: usize) -> u64 {
    if tid >= MAX_TASKS { return 0; }
    task(tid).ticks_run
}

pub fn sc_tick(now: u64) -> bool {
    if !SCHED_ACTIVE.load(Ordering::Relaxed) { return false; }
    let _l = crate::sync::SCHED.lock();
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.sc_period != 0 && t.state != ST_UNUSED && now >= t.sc_period_end {
            if t.sc_obj != 0 && crate::object::sc_live(t.sc_obj) {
                if let Some((refills, n)) = crate::object::sc_refills(t.sc_obj) {
                    if n > 1 {
                        let cur = (t.sc_refill_idx as usize) % n;
                        let nxt = (cur + 1) % n;
                        t.sc_refill_idx = nxt as u8;
                        t.sc_budget = refills[nxt].0;
                        t.sc_period = refills[nxt].1;
                    }
                }
            }
            t.sc_remaining = t.sc_budget;
            let mut pe = t.sc_period_end;
            while pe <= now { pe += t.sc_period; }
            t.sc_period_end = pe;
        }
    }
    let c = cur();
    if c != 0 {
        let t = task_mut(c);
        t.ticks_run += 1;
        if t.sc_period != 0 {
            if t.sc_remaining > 0 { t.sc_remaining -= 1; }
            if t.sc_remaining == 0 { return true; }
        }
    }
    false
}

/// Exit the current task and reschedule away.
pub fn exit_with(code: i64) -> ! {
    let c = cur_tid();
    {
        let _l = crate::sync::sched_lock();
        if c != 0 {
            task_mut(c).exit_code = code;
            ipc::cancel_ipc_locked(c);
            task_mut(c).state = ST_DEAD;
            crate::object::release_task_objects(c);
        }
    }
    schedule();
    loop { crate::arch::idle_halt(); }
}

pub fn yield_now() { schedule(); }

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
    }
}

pub fn park_self() {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        let t = task_mut(me);
        if t.unpark_pending { t.unpark_pending = false; return; }
        t.blk_kind = BLK_NONE;
        t.state = ST_BLOCKED;
    }
    schedule();
    let _l = crate::sync::SCHED.lock();
    task_mut(cur()).unpark_pending = false;
}

pub fn unpark_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_BLOCKED && t.blk_kind == BLK_NONE {
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
    } else {
        t.unpark_pending = true;
    }
    true
}

/// Map a Frame into the caller's VSpace with permissions bounded by the Frame
/// cap's own rights.
pub fn map_frame_into_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let phys = crate::object::frame_info(id)?;
    let size = crate::object::frame_size(id);
    let cr3 = task(tid).cr3;
    if cr3 == 0 { return None; }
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
        if existing == 0 { chosen = Some(va); break; }
        if existing == size
            && crate::arch::probe_paddr(cr3, va).map(|p| p & !0xfff) == Some(phys & !0xfff)
        { chosen = Some(va); break; }
    }
    let va = chosen?;
    let mut perms = 0u64;
    if rights.contains(Rights::READ) { perms |= crate::arch::map::READ; }
    if rights.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
    if perms == 0 { return None; }
    if crate::object::vspace_map_frame_into_root_rights(cr3, id, va, size, perms) { Some(va) } else { None }
}

pub fn map_shared_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let frame = crate::object::shared_frame(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 { return None; }
    let slot = crate::object::shared_va_slot(id)? as u64;
    let va = crate::arch::shared_va_base() + (0x2000 + slot) * crate::arch::shared_va_stride();
    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
    if rights.contains(Rights::WRITE) { flags |= crate::arch::map::WRITE; }
    crate::arch::map_page(cr3, va, frame, flags);
    Some(va)
}

pub fn map_region_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let (base, len) = crate::object::region_info(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 { return None; }
    let va_slot = crate::object::region_va_slot(id)? as u64;
    let va = crate::arch::region_va_base() + va_slot * 0x1000_0000;
    let pages = (len as usize + crate::arch::page_size() as usize - 1) / crate::arch::page_size() as usize;
    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
    if rights.contains(Rights::WRITE) { flags |= crate::arch::map::WRITE; }
    if crate::object::region_is_scatter(id) {
        for p in 0..pages {
            let f = crate::object::region_frame(id, p).unwrap_or(0);
            if f == 0 { return None; }
            crate::arch::map_page(cr3, va + (p as u64) * crate::arch::page_size(), f, flags);
        }
    } else {
        for p in 0..pages {
            crate::arch::map_page(cr3, va + (p as u64) * crate::arch::page_size(),
                base + (p as u64) * crate::arch::page_size(), flags);
        }
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    crate::arch::tlb_flush_all();
    Some(va)
}

pub fn region_phys(id: u64) -> Option<u64> {
    crate::object::region_info(id).map(|(b, _)| b)
}

pub fn detach_vspace(root: u64) {
    if root == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.cr3 == root { t.cr3 = 0; t.pcid = 0; }
    }
}

pub fn unmap_frame_everywhere(frame: u64) -> usize {
    let mut n = 0;
    for i in 0..MAX_TASKS {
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
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = user::USER_STACK_TOP;
    t.state = ST_SUSPENDED;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; paging::free_user_space(pml4); return None; }
    };
    init_task_kstack(t, kphys, ktop);
    let _ = create_task_cspace(tid);
    t.ipcbuf_phys = alloc_ipc_buffer(pml4);
    t.ipcbuf_va = if t.ipcbuf_phys != 0 { IPC_BUF_VA } else { 0 };
    Some(tid)
}

/// Make a suspended task runnable.
pub fn start_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_SUSPENDED { return false; }
    t.state = ST_RUNNABLE;
    rq_enqueue_locked(tid);
    true
}

/// Bind a TCB object to a scheduler task slot (allocated on first use). The
/// TCB's embedded CNode slots provide the CSpace/VSpace/IPC buffer roots.
pub fn ensure_task_for_tcb(tcb_id: u64) -> Option<usize> {
    let bound = crate::object::tcb_bound_tid(tcb_id);
    if bound > 0 && (bound as usize) < MAX_TASKS { return Some(bound as usize); }
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let c_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_CTABLE);
    let v_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_VTABLE);
    let b_cap = crate::object::tcb_slot(tcb_id, crate::object::TCB_BUFFER);
    let t = task_mut(tid);
    t.tcb_obj = tcb_id;
    t.shared_vspace = true;
    t.root_cap = c_cap;
    if let ObjKind::CNode(id) = c_cap.kind { t.cspace = id; }
    if let ObjKind::VSpace(vs) = v_cap.kind {
        if let Some(root) = crate::object::vspace_root(vs) {
            t.cr3 = root;
            t.pcid = crate::object::vspace_pcid(root);
        }
    }
    t.ipcbuf_cap = b_cap;
    let buf_va = crate::object::tcb_ipcbuf_va(tcb_id);
    t.ipcbuf_va = buf_va;
    if let ObjKind::Frame(fid) = b_cap.kind {
        if let Some(phys) = crate::object::frame_info(fid) {
            t.ipcbuf_phys = phys + (buf_va & 0xfff);
        }
    }
    t.regs = crate::object::tcb_regs(tcb_id);
    t.tls_base = crate::object::tcb_tls_base(tcb_id);
    t.regs_valid = true;
    t.prio = crate::object::tcb_prio(tcb_id);
    t.mcp = crate::object::tcb_mcp(tcb_id);
    t.domain = crate::object::tcb_domain(tcb_id);
    t.fpu_disabled = (crate::object::tcb_flags(tcb_id) & TCB_FLAG_FPU_DISABLED) != 0;
    t.state = ST_SUSPENDED;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = alloc_kstack()?;
    init_task_kstack(t, kphys, ktop);
    let fh = crate::object::tcb_slot(tcb_id, crate::object::TCB_FAULT_HANDLER);
    t.fault_cap = fh;
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    Some(tid)
}
