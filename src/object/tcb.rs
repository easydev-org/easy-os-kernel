//! Object subsystem: TCB / SchedContext / Reply objects.
#![allow(dead_code)]

use super::*;

/// Embedded CNode slot indices in a seL4 MCS TCB (re-exported from cap.rs).
pub use crate::cap::{TCB_CTABLE, TCB_VTABLE, TCB_BUFFER, TCB_FAULT_HANDLER, TCB_TIMEOUT_HANDLER};

/// seL4 `tcb_t`: the whole thread control block (kernel state + scheduler
/// state). This is the single thread struct: it lives in the TCB object's
/// untyped memory at `tcb_state_offset()` (after the embedded `cte_t[16]`),
/// and the scheduler operates on it directly through its tid. There is no
/// separate `Task` side table.
pub type TcbObjectState = crate::sched::Task;

#[inline]
pub(crate) fn tcb_state_offset() -> usize { crate::cap::tcb_state_offset() }

#[inline(always)]
fn tcb_base(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            let b = (*objs())[i].frame;
            if b != 0 { Some(b) } else { None }
        }
        _ => None,
    }
}

/// Initialise a TCB object's memory: seL4 cte_t[] at offset 0 (null MDB) and
/// `TcbObjectState` at TCB_OFFSET.
pub fn init_tcb_object_memory(base: u64) {
    if base == 0 { return; }
    unsafe {
        let ctes = base as *mut crate::cap::Cte;
        for k in 0..crate::cap::TCB_CNODE_SLOTS {
            core::ptr::write(ctes.add(k), crate::cap::Cte::EMPTY);
        }
        let st = (base + crate::cap::tcb_state_offset() as u64) as *mut TcbObjectState;
        core::ptr::write(st, crate::sched::Task::new());
    }
}

#[inline]
unsafe fn tcb_ctes(base: u64) -> &'static mut [crate::cap::Cte; crate::cap::TCB_CNODE_SLOTS] {
    &mut *(base as *mut [crate::cap::Cte; crate::cap::TCB_CNODE_SLOTS])
}

#[inline]
unsafe fn tcb_state_mut(base: u64) -> &'static mut TcbObjectState {
    &mut *((base + crate::cap::tcb_state_offset() as u64) as *mut TcbObjectState)
}

/// Pointer to the TCB object's in-memory thread state (the single `tcb_t`).
pub fn tcb_state_ptr(tcb_id: u64) -> Option<u64> {
    tcb_base(tcb_id).map(|b| b + crate::cap::tcb_state_offset() as u64)
}

pub fn tcb_configure(tcb_id: u64, entry: u64, stack: u64) -> bool {
    tcb_configure_state(tcb_id, entry, stack) == Some(())
}
fn tcb_configure_state(tcb_id: u64, entry: u64, stack: u64) -> Option<()> {
    tcb_with_state(tcb_id, |s| { s.entry = entry; s.user_rsp = stack; })
}

pub fn tcb_set_space(tcb_id: u64, vspace_root: u64, cspace_id: u64) -> bool {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            let _ = i;
            tcb_with_state(tcb_id, |st| {
                if vspace_root != 0 { st.cr3 = vspace_root; }
                st.cspace = cspace_id;
                st.cnode_tbl = crate::object::cnode_table(cspace_id).map(|tbl| tbl as *mut crate::cap::CapTable).unwrap_or(core::ptr::null_mut());
            });
            true
        }
        _ => false,
    }
}

pub fn tcb_space_of(tcb_id: u64) -> Option<(u64, u64)> {
    tcb_with_state(tcb_id, |s| (s.cr3, s.cspace))
}


pub fn tcb_config(tcb_id: u64) -> Option<(u64, u64)> {
    tcb_with_state(tcb_id, |s| (s.entry, s.user_rsp))
}

pub fn tcb_bound_tid(tcb_id: u64) -> i32 {
    tcb_with_state(tcb_id, |s| s.tid).unwrap_or(-1)
}

pub fn tcb_create_for_task(tid: usize) -> u64 {
    let id = match crate::object::create(ObjType::Tcb) { Some(id) => id, None => return 0 };
    tcb_set_tid(id, tid as i32);
    id
}

#[allow(dead_code)]
pub fn tcb_of_task(tid: usize) -> u64 {
    if tid == 0 || tid >= crate::sched::task_count() { return 0; }
    for i in crate::object::live_entry_addrs() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb
            && tcb_bound_tid(crate::object::obj_id_at(i)) == tid as i32 {
            return crate::object::obj_id_at(i);
        }
    }
    0
}

pub fn tcb_set_tid(tcb_id: u64, tid: i32) {
    let _ = tcb_with_state(tcb_id, |s| { s.tid = tid; });
}

/// Get the capability in one of the TCB's embedded CNode slots.
/// Read the cap stored in TCB embedded slot `slot` of live TCB `tcb_id`.
pub fn tcb_slot_cap(tcb_id: u64, slot: usize) -> crate::cap::Cap {
    tcb_slot(tcb_id, slot)
}

#[inline(always)]
pub fn tcb_slot(tcb_id: u64, slot: usize) -> crate::cap::Cap {
    if slot >= crate::cap::TCB_CNODE_SLOTS { return crate::cap::EMPTY_CAP; }
    match tcb_base(tcb_id) {
        Some(b) => unsafe { tcb_ctes(b)[slot].cap },
        None => crate::cap::EMPTY_CAP,
    }
}

/// Mirror a TCB embedded slot write into the bound task's scheduler cache
/// (`root_cap` / `ipcbuf_cap` / `fault_cap` / `timeout_cap`).
pub fn tcb_mirror_slot(tcb_id: u64, slot: usize, cap: crate::cap::Cap) {
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        let t = crate::sched::task_mut(tid as usize);
        match slot {
            crate::cap::TCB_CTABLE => t.root_cap = cap,
            crate::cap::TCB_BUFFER => t.ipcbuf_cap = cap,
            crate::cap::TCB_FAULT_HANDLER => t.fault_cap = cap,
            crate::cap::TCB_TIMEOUT_HANDLER => t.timeout_cap = cap,
            _ => {}
        }
    }
}

/// Physical base of the TCB object `tcb_id` (its embedded `cte_t[]` array).
pub fn tcb_base_addr(tcb_id: u64) -> Option<u64> { tcb_base(tcb_id) }

/// seL4 `installTCBCap` / `invokeTCB_ThreadControlCaps`: replace the capability
/// in TCB embedded slot `index` (cTable/vTable/buffer/fault/timeout) with
/// `new_cap`. The old cap is deleted with `cteDelete(rootSlot, true)` (so
/// `isFinalCapability` decides whether its object is destroyed) and the new
/// cap is inserted with `cteInsert(newCap, srcSlot, rootSlot)` — the caller's
/// source slot becomes its MDB parent, exactly as in seL4.
pub fn tcb_install_cap(tcb_id: u64, index: usize, new_cap: crate::cap::Cap,
                      src_tid: usize, src_slot: Option<crate::cspace::SlotRef>) -> bool {
    if index >= crate::cap::TCB_CNODE_SLOTS { return false; }
    let base = match tcb_base(tcb_id) { Some(b) => b, None => return false };
    let root = crate::cspace::SlotRef { cnode_id: base, index };
    // cteDelete(rootSlot, true): finalise the old cap, then empty the CTE.
    let old = root.cap(0);
    if !old.is_null() {
        crate::syscall::empty_slot_and_finalise(0, root);
    }
    if !new_cap.is_null() {
        match src_slot {
            Some(ss) => crate::cspace::cte_insert_cross(src_tid, new_cap, ss, 0, root),
            None => { let _ = root.set(0, new_cap); }
        }
    }
    tcb_mirror_slot(tcb_id, index, new_cap);
    true
}

/// Kernel-internal direct write of a TCB embedded slot (boot-time setup only;
/// no MDB parent). Kept for the root-task bootstrap where seL4 uses
/// `write_slot`-style setup; all runtime TCB invocations use `tcb_install_cap`.
pub fn tcb_set_slot(tcb_id: u64, slot: usize, cap: crate::cap::Cap) -> bool {
    if slot >= crate::cap::TCB_CNODE_SLOTS { return false; }
    match tcb_base(tcb_id) {
        Some(b) => { unsafe { tcb_ctes(b)[slot].cap = cap; } }
        None => return false,
    }
    tcb_mirror_slot(tcb_id, slot, cap);
    true
}

/// Run `f` with the TCB object's kernel-state region (base + TCB_OFFSET).
#[inline]
fn tcb_with_state<R>(tcb_id: u64, f: impl FnOnce(&mut TcbObjectState) -> R) -> Option<R> {
    let b = tcb_base(tcb_id)?;
    Some(f(unsafe { tcb_state_mut(b) }))
}

pub fn tcb_ipcbuf_va(tcb_id: u64) -> u64 {
    tcb_with_state(tcb_id, |s| s.ipcbuf_va).unwrap_or(0)
}

pub fn tcb_set_ipcbuf_va(tcb_id: u64, va: u64) -> bool {
    let ok = match tcb_with_state(tcb_id, |s| { s.ipcbuf_va = va; }) { Some(()) => true, None => false };
    mirror_task(tcb_id, |t| t.ipcbuf_va = va);
    ok
}

pub fn tcb_ipcbuf_phys(tcb_id: u64) -> u64 {
    tcb_with_state(tcb_id, |s| s.ipcbuf_phys).unwrap_or(0)
}

pub fn tcb_set_ipcbuf_phys(tcb_id: u64, phys: u64) {
    let _ = tcb_with_state(tcb_id, |s| { s.ipcbuf_phys = phys; });
    mirror_task(tcb_id, |t| t.ipcbuf_phys = phys);
}

/// The scheduler's Task slot for a bound TCB is the TCB object's own
/// in-memory state (`bind_task_to_tcb_state`), so no mirror copy exists.
#[inline]
fn mirror_task(_tcb_id: u64, _f: impl FnOnce(&mut crate::sched::Task)) {}

pub fn tcb_prio(tcb_id: u64) -> u8 { tcb_with_state(tcb_id, |s| s.prio).unwrap_or(0) }
pub fn tcb_mcp(tcb_id: u64) -> u8 { tcb_with_state(tcb_id, |s| s.mcp).unwrap_or(0) }
pub fn tcb_set_prio(tcb_id: u64, p: u8) {
    let _ = tcb_with_state(tcb_id, |s| { s.prio = p; });
    mirror_task(tcb_id, |t| t.prio = p);
}
pub fn tcb_set_mcp(tcb_id: u64, p: u8) {
    let _ = tcb_with_state(tcb_id, |s| { s.mcp = p; });
    mirror_task(tcb_id, |t| t.mcp = p);
}

/// Read a task's TCB VTable cap directly from the TCB object's embedded CNode.
/// A task's `Task` state lives inside its TCB object at `tcb_state_offset()`,
/// so the base (and therefore the embedded cte_t[1]) is derived from the Task
/// pointer itself, avoiding the object-table lookup (`tcb_slot`/`idx`).
#[inline(always)]
pub fn task_vtable_cap(t: &crate::sched::Task) -> crate::cap::Cap {
    if t.tcb_obj == 0 { return crate::cap::EMPTY_CAP; }
    let base = (t as *const crate::sched::Task as u64)
        .wrapping_sub(crate::cap::tcb_state_offset() as u64);
    if t.tcb_obj != base.wrapping_add(crate::cap::tcb_entry_offset() as u64) {
        return crate::cap::EMPTY_CAP;
    }
    unsafe { (*(base as *const [crate::cap::Cte; crate::cap::TCB_CNODE_SLOTS]))[TCB_VTABLE].cap }
}

/// seL4 `isValidVTableRoot_fp` + `findMapForASID` fastpath precondition for
/// the thread `t`: its TCB VTable cap must be a mapped VSpace root whose ASID
/// still maps to the same root page. Returns the root page (0 if the check
/// fails, which sends the caller to the slow path).
#[inline(always)]
pub fn tcb_vtable_root_valid_t(t: &crate::sched::Task) -> u64 {
    if t.cr3 == 0 { return 0; }
    let vc = task_vtable_cap(t);
    // seL4 per-arch isValidVTableRoot_fp:
    //   x86/aarch64: pml4/vspace cap + mapped
    //   riscv64:     page_table cap + mapped (PageTable cap is the root cap)
    #[cfg(target_arch = "riscv64")]
    if vc.cap_type() != crate::cap::captype::PAGE_TABLE || !vc.vspace_is_mapped() { return 0; }
    #[cfg(not(target_arch = "riscv64"))]
    if vc.cap_type() != crate::cap::captype::VSPACE || !vc.vspace_is_mapped() { return 0; }
    let asid = vc.vspace_mapped_asid();
    // seL4 findVSpaceForASID (riscv: asid_map_vspace entry stores the root
    // pointer; the check compares that pointer with the cap's root pointer).
    let (ty, root) = asid_map_entry(asid);
    if ty != ASID_MAP_VSPACE {
        // riscv caps store asid in a different field; accept either.
        return 0;
    }
    if root != t.cr3 { return 0; }
    t.cr3
}

#[inline(always)]
pub fn tcb_vtable_root_valid(tid: usize) -> u64 {
    tcb_vtable_root_valid_t(crate::sched::task(tid))
}

pub fn tcb_sc(tcb_id: u64) -> u64 { tcb_with_state(tcb_id, |s| s.sc_obj).unwrap_or(0) }
pub fn tcb_set_sc(tcb_id: u64, sc: u64) -> bool {
    match tcb_with_state(tcb_id, |s| { s.sc_obj = sc; s.sc_ptr = crate::object::sc_state_ptr(sc); }) {
        Some(()) => true, None => false,
    }
}

pub fn tcb_bound_ntfn(tcb_id: u64) -> u64 { tcb_with_state(tcb_id, |s| s.bound_ntfn).unwrap_or(0) }
pub fn tcb_set_bound_ntfn(tcb_id: u64, ntfn: u64) -> bool {
    let ok = match tcb_with_state(tcb_id, |s| { s.bound_ntfn = ntfn; }) { Some(()) => true, None => false };
    mirror_task(tcb_id, |t| t.bound_ntfn = ntfn);
    ok
}

pub fn tcb_fault(tcb_id: u64) -> FaultInfo {
    tcb_with_state(tcb_id, |s| s.fault).unwrap_or(FaultInfo::null())
}
pub fn tcb_set_fault(tcb_id: u64, f: FaultInfo) {
    let _ = tcb_with_state(tcb_id, |s| { s.fault = f; });
    mirror_task(tcb_id, |t| t.fault = f);
}

pub fn tcb_lookup_fault(tcb_id: u64) -> crate::error::LookupFault {
    tcb_with_state(tcb_id, |s| s.lookup_fault).unwrap_or(crate::error::LookupFault::none())
}
pub fn tcb_set_lookup_fault(tcb_id: u64, lf: crate::error::LookupFault) {
    let _ = tcb_with_state(tcb_id, |s| { s.lookup_fault = lf; });
    mirror_task(tcb_id, |t| t.lookup_fault = lf);
}

pub fn tcb_flags(tcb_id: u64) -> u64 { tcb_with_state(tcb_id, |s| s.flags).unwrap_or(0) }
pub fn tcb_set_flags(tcb_id: u64, f: u64) {
    let _ = tcb_with_state(tcb_id, |s| { s.flags = f; });
    mirror_task(tcb_id, |t| t.fpu_disabled = (f & crate::abi::TCB_FLAG_FPU_DISABLED) != 0);
}

pub fn tcb_domain(tcb_id: u64) -> u8 { tcb_with_state(tcb_id, |s| s.domain).unwrap_or(0) }
pub fn tcb_set_domain(tcb_id: u64, d: u8) {
    let _ = tcb_with_state(tcb_id, |s| { s.domain = d; });
    mirror_task(tcb_id, |t| t.domain = d);
}

pub fn tcb_set_entry_stack(tcb_id: u64, entry: u64, stack: u64) {
    let _ = tcb_with_state(tcb_id, |s| { s.entry = entry; s.user_rsp = stack; });
    mirror_task(tcb_id, |t| { t.entry = entry; t.user_rsp = stack; });
}

pub fn tcb_entry_stack(tcb_id: u64) -> (u64, u64) {
    tcb_with_state(tcb_id, |s| (s.entry, s.user_rsp)).unwrap_or((0, 0))
}

/// Saved user register context (live in the TCB object; a bound task mirrors it
/// into its scheduler slot).
pub fn tcb_regs(tcb_id: u64) -> [u64; crate::arch::TRAP_WORDS] {
    // TCB object memory is authoritative; the bound Task's copy is a mirror.
    // Fall back to the Task cache when the state region is unavailable (e.g.
    // a TCB created before the untyped object memory existed).
    if let Some(b) = tcb_base(tcb_id) {
        return unsafe { tcb_state_mut(b).regs };
    }
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        return crate::sched::task_ref(tid as usize).regs;
    }
    [0u64; crate::arch::TRAP_WORDS]
}

pub fn tcb_set_regs(tcb_id: u64, regs: &[u64]) {
    let n = regs.len().min(crate::arch::TRAP_WORDS);
    // The scheduler Task for a bound TCB IS the TCB object's state region, so
    // writing through tcb_with_state is sufficient (no second copy).
    if let Some(b) = tcb_base(tcb_id) {
        let s = unsafe { tcb_state_mut(b) };
        for k in 0..n { s.regs[k] = regs[k]; }
        #[cfg(target_arch = "riscv64")]
        { let i = crate::regs::TLS_BASE as usize; if i < s.regs.len() { s.tls_base = s.regs[i]; } }
        s.regs_valid = true;
        return;
    }
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        let t = crate::sched::task_mut(tid as usize);
        for k in 0..n { t.regs[k] = regs[k]; }
        #[cfg(target_arch = "riscv64")]
        { let i = crate::regs::TLS_BASE as usize; if i < t.regs.len() { t.tls_base = t.regs[i]; } }
        t.regs_valid = true;
    }
}

pub fn tcb_tls_base(tcb_id: u64) -> u64 {
    tcb_with_state(tcb_id, |s| s.tls_base).unwrap_or(0)
}

pub fn tcb_set_tls_base(tcb_id: u64, v: u64) {
    let _ = tcb_with_state(tcb_id, |s| {
        s.tls_base = v;
        // riscv64: TLS_BASE is tp (x4) inside the saved GPR context.
        #[cfg(target_arch = "riscv64")]
        { let i = crate::regs::TLS_BASE as usize; if i < s.regs.len() { s.regs[i] = v; } }
    });
    mirror_task(tcb_id, |t| t.tls_base = v);
}

/// Arch extra GP context register (x86_64 GS_BASE / aarch64 TPIDRRO_EL0).
pub fn tcb_extra_gp(tcb_id: u64) -> u64 {
    tcb_with_state(tcb_id, |s| s.extra_gp).unwrap_or(0)
}
pub fn tcb_set_extra_gp(tcb_id: u64, v: u64) {
    let _ = tcb_with_state(tcb_id, |s| { s.extra_gp = v; });
}

/// Set TLS base for a bound task: write the authoritative TCB object if any.
pub fn tcb_set_tls_for_task(tid: usize, v: u64) {
    let tcb = crate::sched::task_ref(tid).tcb_obj;
    if tcb != 0 { tcb_set_tls_base(tcb, v); }
    let t = crate::sched::task_mut(tid);
    t.tls_base = v;
    #[cfg(target_arch = "riscv64")]
    { let i = crate::regs::TLS_BASE as usize; if i < t.regs.len() { t.regs[i] = v; } }
}

/// Authoritative IPC blocking state (seL4 tcbState + reply fields).
pub fn tcb_blk(tcb_id: u64) -> (u8, u64, u64, bool, bool, bool, u64, u64, u64, bool) {
    tcb_with_state(tcb_id, |s| {
        (s.blk_kind, s.blk_obj, s.blk_badge, s.blk_can_grant, s.blk_can_grant_reply,
         s.blk_is_call, s.pending_reply_obj, s.saved_reply_obj, s.last_badge,
         s.faulting)
    }).unwrap_or((0, 0, 0, false, false, false, 0, 0, 0, false))
}

pub fn tcb_set_blk(tcb_id: u64, blk: (u8, u64, u64, bool, bool, bool, u64, u64, u64, bool)) {
    let _ = tcb_with_state(tcb_id, |s| {
        s.blk_kind = blk.0; s.blk_obj = blk.1; s.blk_badge = blk.2;
        s.blk_can_grant = blk.3; s.blk_can_grant_reply = blk.4;
        s.blk_is_call = blk.5; s.pending_reply_obj = blk.6; s.saved_reply_obj = blk.7;
        s.last_badge = blk.8; s.faulting = blk.9;
    });
}

pub fn tcb_state(tcb_id: u64) -> u8 {
    tcb_with_state(tcb_id, |s| s.state).unwrap_or(0)
}

/// Mirror the scheduler-visible thread state, fault record and IPC blocking
/// state into the TCB object (seL4 `tcb_t` is the authoritative thread state).
pub fn tcb_sync_thread(tcb_id: u64, state: u8, fault: FaultInfo,
                       lf: crate::error::LookupFault,
                       blk: (u8, u64, u64, bool, bool, bool, u64, u64, u64, bool)) {
    let _ = tcb_with_state(tcb_id, |s| {
        s.state = state;
        s.fault = fault;
        s.lookup_fault = lf;
        s.blk_kind = blk.0; s.blk_obj = blk.1; s.blk_badge = blk.2;
        s.blk_can_grant = blk.3; s.blk_can_grant_reply = blk.4;
        s.blk_is_call = blk.5; s.pending_reply_obj = blk.6; s.saved_reply_obj = blk.7;
        s.last_badge = blk.8; s.faulting = blk.9;
    });
}

pub fn tcb_fpu(tcb_id: u64) -> crate::sched::FpuArea {
    tcb_with_state(tcb_id, |s| s.fpu).unwrap_or(crate::sched::FpuArea::init_state())
}

pub fn tcb_set_fpu(tcb_id: u64, fpu: crate::sched::FpuArea) {
    let _ = tcb_with_state(tcb_id, |s| { s.fpu = fpu; });
}

pub fn tcb_fpu_ptr(tcb_id: u64) -> *mut crate::sched::FpuArea {
    if let Some(b) = tcb_base(tcb_id) {
        return unsafe { &mut tcb_state_mut(b).fpu as *mut crate::sched::FpuArea };
    }
    core::ptr::null_mut()
}

pub fn tcb_name(tcb_id: u64) -> [u8; 16] {
    tcb_with_state(tcb_id, |s| s.name).unwrap_or([0u8; 16])
}

/// Set a TCB debug name (`seL4_DebugNameThread`), stored in the TCB object.
pub fn tcb_set_name(tcb_id: u64, name: &[u8], len: usize) {
    let _ = tcb_with_state(tcb_id, |s| {
        let n = len.min(15);
        s.name = [0u8; 16];
        for k in 0..n { s.name[k] = name[k]; }
    });
}

/// Bound VCPU object id (seL4 `tcbArch.tcbVCPU`).
pub fn tcb_vcpu(tcb_id: u64) -> Option<u64> {
    let v = tcb_with_state(tcb_id, |s| s.vcpu_obj).unwrap_or(0);
    if v != 0 { Some(v) } else { None }
}
pub fn tcb_set_vcpu(tcb_id: u64, vcpu_id: u64) {
    let _ = tcb_with_state(tcb_id, |s| { s.vcpu_obj = vcpu_id; });
}
pub fn tcb_set_vcpu_ept(tcb_id: u64, ept_id: u64) {
    let _ = tcb_with_state(tcb_id, |s| { s.ept = ept_id; });
}
pub fn tcb_vcpu_ept(tcb_id: u64) -> u64 {
    tcb_with_state(tcb_id, |s| s.ept).unwrap_or(0)
}

// ---- SchedContext ----

/// seL4 `seL4_CoreSchedContextBytes` (10 words + 6*8) and `seL4_RefillSizeBytes`.
pub const SC_CORE_BYTES: u64 = 10 * 8 + 6 * 8;
pub const SC_REFILL_BYTES: u64 = 2 * 8;

/// seL4 `seL4_MaxExtraRefills(size)`: maximum extra refills for an SC of
/// `size_bits` bytes (`(2^size_bits - CoreSchedContextBytes) / RefillSizeBytes`).
pub fn sc_absolute_max_refills(size_bits: u32) -> u64 {
    if size_bits < 7 { return 0; }
    let bytes = 1u64 << size_bits;
    let extra = (bytes.saturating_sub(SC_CORE_BYTES)) / SC_REFILL_BYTES;
    // seL4 counts the two minimum refills separately; the cap-size formula
    // yields the extra slots, so total capacity is MIN_REFILLS + extra.
    2 + extra
}

/// seL4 `refill_new`/`refill_update`: install head refill (budget available
/// now, +period for the tail) with capacity `max_refills`; round-robin
/// (period == 0) uses exactly the minimum two refills (head + empty tail).
pub fn sc_configure_refills(sc_id: u64, budget: u64, period: u64, max_refills: u8) -> bool {
    if budget == 0 { return false; }
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &mut (*objs())[i];
            // seL4 round-robin: budget == period is stored as period 0.
            let period = if period != 0 && budget == period { 0 } else { period };
            sc_state_mut(e).budget = budget;
            sc_state_mut(e).period = period;
            let cap = (max_refills.max(2) as usize).min(sc_refill_cap(e));
            sc_state_mut(e).refill_max = cap as u8;
            // seL4 refill_new: head = tail = 0; head = { now, budget };
            // round-robin (period == 0) appends an empty accounting tail.
            let now = crate::clock::now();
            for k in 0..MAX_SC_REFILL { sc_refill_set(e, k, (0, 0)); }
            sc_refill_set(e, 0, (now, budget));
            if period == 0 && cap >= 2 {
                sc_refill_set(e, 1, (now, 0));
                sc_state_mut(e).refill_head = 0;
                sc_state_mut(e).refill_tail = 1;
                sc_state_mut(e).refill_n = 2;
            } else {
                sc_state_mut(e).refill_head = 0;
                sc_state_mut(e).refill_tail = 0;
                sc_state_mut(e).refill_n = 1;
            }
            true
        }
        _ => false,
    }
}

pub fn sc_configure(sc_id: u64, budget: u64, period: u64) -> bool {
    sc_configure_refills(sc_id, budget, period, 2)
}

/// seL4 `refill_tail_time`/`refill_head`: next refill time for the head.
pub fn sc_refill_times(sc_id: u64) -> Option<([(u64, u64); MAX_SC_REFILL], usize)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext =>
            Some((sc_refill_array(&(*objs())[i]), sc_state_mut(&mut (*objs())[i]).refill_n as usize)),
        _ => None,
    }
}

pub fn sc_add_refill(sc_id: u64, budget: u64, period: u64) -> bool {
    if budget == 0 || period == 0 { return false; }
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
            && sc_state_mut(&mut (*objs())[i]).tcb < 0 =>
        {
            let n = sc_state_mut(&mut (*objs())[i]).refill_n as usize;
            if n == 0 || n >= sc_refill_cap(&(*objs())[i]) { return false; }
            sc_refill_set(&(*objs())[i], n, (budget, period));
            sc_state_mut(&mut (*objs())[i]).refill_n = (n + 1) as u8;
            true
        }
        _ => false,
    }
}

pub fn sc_refills(sc_id: u64) -> Option<([(u64, u64); MAX_SC_REFILL], usize)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            Some((sc_refill_array(&(*objs())[i]), sc_state_mut(&mut (*objs())[i]).refill_n as usize))
        }
        _ => None,
    }
}

// ---- seL4 sporadic refill queue (src/kernel/sporadic.c) ----
// Each slot is (rTime, rAmount); the queue is a circular buffer indexed by
// scRefillHead/Tail with capacity scRefillMax.

#[inline]
fn refill_next(max: usize, idx: usize) -> usize { if idx + 1 >= max { 0 } else { idx + 1 } }

fn refill_index(e: &Entry, idx: usize) -> (u64, u64) { sc_refill_get(e, idx) }

fn sc_refill_array(e: &Entry) -> [(u64, u64); MAX_SC_REFILL] {
    let mut a = [(0u64, 0u64); MAX_SC_REFILL];
    for k in 0..MAX_SC_REFILL { a[k] = sc_refill_get(e, k); }
    a
}

fn refill_size(e: &Entry) -> usize {
    let (h, t, m) = (sc_state_mut(e).refill_head as usize, sc_state_mut(e).refill_tail as usize, sc_state_mut(e).refill_max as usize);
    if m == 0 { return 0; }
    if h <= t { t - h + 1 } else { t + 1 + (m - h) }
}

fn refill_head_val(e: &Entry) -> (u64, u64) { refill_index(e, sc_state_mut(e).refill_head as usize) }
fn refill_tail_val(e: &Entry) -> (u64, u64) { refill_index(e, sc_state_mut(e).refill_tail as usize) }

fn refill_set(e: &mut Entry, idx: usize, v: (u64, u64)) {
    sc_refill_set(e, idx, v);
}

fn refill_add_tail(e: &mut Entry, v: (u64, u64)) {
    let m = sc_state_mut(e).refill_max as usize;
    if m == 0 { return; }
    let nt = refill_next(m, sc_state_mut(e).refill_tail as usize);
    sc_state_mut(e).refill_tail = nt as u8;
    refill_set(e, nt, v);
    let sz = refill_size(e);
    sc_state_mut(e).refill_n = sz as u8;
}

fn refill_pop_head(e: &mut Entry) -> (u64, u64) {
    let m = sc_state_mut(e).refill_max as usize;
    let v = refill_head_val(e);
    sc_state_mut(e).refill_head = refill_next(m, sc_state_mut(e).refill_head as usize) as u8;
    let sz = refill_size(e);
    sc_state_mut(e).refill_n = sz as u8;
    v
}

/// Scheduler integration: read the head refill (rTime, rAmount) for an SC.
pub fn sc_refill_head(sc_id: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if sc_state_mut(e).refill_max == 0 { None } else { Some(refill_head_val(e)) }
        }
        _ => None,
    }
}

/// Scheduler integration: when the current refill period has elapsed, advance
/// the circular queue to the next refill and return its (rTime, rAmount).
pub fn sc_refill_advance(sc_id: u64, now: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            unsafe {
                let e = &mut (*objs())[i];
                if sc_state_mut(e).refill_max == 0 { return None; }
                // Round-robin (period 0): the head refill is always available;
                // the empty tail only accounts for used time.
                if sc_state_mut(e).period == 0 {
                    return Some(refill_head_val(e));
                }
                let mut guard = 0;
                while refill_size(e) > 1 && guard < MAX_SC_REFILL {
                    let h = refill_head_val(e);
                    if h.0 > now { break; }
                    // Advance to the next refill when the next one is due.
                    let next_idx = refill_next(sc_state_mut(e).refill_max as usize, sc_state_mut(e).refill_head as usize);
                    let next = refill_index(e, next_idx);
                    if next.0 <= now {
                        let _ = refill_pop_head(e);
                    } else { break; }
                    guard += 1;
                }
                Some(refill_head_val(e))
            }
        }
        _ => None,
    }
}

/// Period of the SC (0 = round-robin).
pub fn sc_sporadic_period(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).period,
        _ => 0,
    }
}

/// seL4 `refill_ready` + `refill_sufficient`: whether a thread bound to this
/// SC is currently schedulable/pickable (head refill ready and has budget).
#[inline]
pub fn sc_thread_pickable(sc_id: u64, now: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if sc_state_mut(e).refill_max == 0 { return false; }
            let h = refill_head_val(e);
            // Round-robin (period == 0) is always ready with its head budget.
            if sc_state_mut(e).period == 0 { return h.1 > 0 || sc_state_mut(e).budget > 0; }
            h.0 <= now && h.1 > 0
        }
        _ => true,
    }
}

/// seL4 `sc_refill_ready`: head refill is eligible (rTime <= now).
pub fn sc_refill_ready(sc_id: u64, now: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if sc_state_mut(e).refill_max == 0 { return false; }
            let h = refill_head_val(e);
            h.0 <= now
        }
        _ => false,
    }
}

/// seL4 `refill_ready`/`refill_sufficient(usage=0)`: head has budget left.
pub fn sc_refill_sufficient(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if sc_state_mut(e).refill_max == 0 { return false; }
            let h = refill_head_val(e);
            h.1 >= 1
        }
        _ => false,
    }
}

/// seL4 `refill_unblock_check`: if the SC is released, advance the head's
/// activation time to now and merge overlapping replenishments.
pub fn sc_refill_unblock(sc_id: u64, now: u64) {
    if let Some(i) = idx(sc_id) {
        if !(*objs())[i].live || (*objs())[i].ty != ObjType::SchedContext { return; }
        unsafe {
            let e = &mut (*objs())[i];
            if sc_state_mut(e).period == 0 || sc_state_mut(e).refill_max == 0 { return; }
            let h = refill_head_val(e);
            if h.0 <= now {
                refill_set(e, sc_state_mut(e).refill_head as usize, (now, h.1));
                while refill_size(e) > 1 {
                    let head = refill_head_val(e);
                    let next_idx = refill_next(sc_state_mut(e).refill_max as usize, sc_state_mut(e).refill_head as usize);
                    let next = refill_index(e, next_idx);
                    if next.0 <= head.0 + head.1 {
                        let old = refill_pop_head(e);
                        let nh = refill_head_val(e);
                        refill_set(e, sc_state_mut(e).refill_head as usize, (old.0, old.1 + nh.1));
                    } else { break; }
                }
            }
        }
    }
}

/// seL4 `refill_update(new_period, new_budget, new_max_refills)` on an active
/// SC preserving the sliding-window constraint (head preserved, truncated to
/// one refill, then remainder scheduled one period in the future).
pub fn sc_refill_update(sc_id: u64, budget: u64, period: u64, max_refills: u8, now: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext && sc_state_mut(&mut (*objs())[i]).refill_max > 0 => {
            unsafe {
                let e = &mut (*objs())[i];
                let cap = (max_refills.max(2) as usize).min(sc_refill_cap(e));
                let mut head = refill_head_val(e);
                sc_state_mut(e).budget = budget;
                sc_state_mut(e).period = period;
                
                sc_state_mut(e).refill_max = cap as u8;
                sc_state_mut(e).refill_head = 0;
                sc_state_mut(e).refill_tail = 0;
                sc_state_mut(e).refill_n = 1;
                for k in 0..MAX_SC_REFILL { if k != 0 { sc_refill_set(e, k, (0, 0)); } }
                if head.0 <= now { head.0 = now; }
                if head.1 >= budget {
                    head.1 = budget;
                    sc_refill_set(e, 0, head);
                    if period == 0 && cap >= 2 {
                        sc_refill_set(e, 1, (head.0, 0));
                        sc_state_mut(e).refill_tail = 1;
                        sc_state_mut(e).refill_n = 2;
                    }
                } else {
                    sc_refill_set(e, 0, head);
                    let rest = (head.0.saturating_add(period), budget - head.1);
                    sc_state_mut(e).refill_tail = 1;
                    sc_refill_set(e, 1, rest);
                    sc_state_mut(e).refill_n = 2;
                }
                true
            }
        }
        _ => false,
    }
}

/// seL4 `refill_budget_check(usage)`: charge `usage` ticks to the SC's head
/// refill: split the head (advance rTime by usage, schedule the used part one
/// period later merging into the tail), handle overrun by rotating fully
/// consumed heads, and merge until the head holds the minimum budget.
pub fn sc_refill_charge(sc_id: u64, usage: u64, now: u64, min_budget: u64) -> bool {
    let Some(i) = idx(sc_id) else { return false };
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::SchedContext { return false; }
    unsafe {
        let e = &mut (*objs())[i];
        if sc_state_mut(e).refill_max == 0 { return false; }
        if sc_state_mut(e).period == 0 {
            // seL4 chargeBudget (round-robin): head.rAmount += tail.rAmount;
            // tail.rAmount = 0. The round-robin budget is always available
            // (endTimeslice re-appends the thread); used time is accounted in
            // the tail and folded back here.
            let h = refill_head_val(e);
            let t = refill_tail_val(e);
            refill_set(e, sc_state_mut(e).refill_head as usize, (h.0, h.1.saturating_add(t.1)));
            refill_set(e, sc_state_mut(e).refill_tail as usize, (t.0, 0));
            let _ = (usage, min_budget);
            return true;
        }
        let m = sc_state_mut(e).refill_max as usize;
        let mut left = usage;
        // handle_overrun: fully consume heads while usage covers the head.
        let mut guard = 0;
        while refill_size(e) > 0 && guard < MAX_SC_REFILL * 2 {
            guard += 1;
            let h = refill_head_val(e);
            if h.1 > left { break; }
            if h.1 == 0 {
                if refill_size(e) > 1 { let _ = refill_pop_head(e); continue; }
                break;
            }
            if refill_size(e) == 1 {
                refill_set(e, 0, (h.0.saturating_add(sc_state_mut(e).period), h.1));
                left = left.saturating_sub(h.1);
                break;
            }
            let old = refill_pop_head(e);
            left = left.saturating_sub(old.1);
            // schedule_used(old with rTime + period)
            schedule_used(e, (old.0.saturating_add(sc_state_mut(e).period), old.1));
        }
        let h = refill_head_val(e);
        if left > 0 && h.1 > left {
            let used = (h.0.saturating_add(sc_state_mut(e).period), left);
            refill_set(e, sc_state_mut(e).refill_head as usize, (h.0.saturating_add(left), h.1 - left));
            schedule_used(e, used);
        }
        // Ensure head has at least min_budget by merging non-overlapping next.
        while refill_size(e) > 1 {
            let h = refill_head_val(e);
            if h.1 >= min_budget { break; }
            let old = refill_pop_head(e);
            let nh = refill_head_val(e);
            refill_set(e, sc_state_mut(e).refill_head as usize, (nh.0.saturating_sub(old.1), nh.1 + old.1));
        }
        let _ = (m, now);
        true
    }
}

fn schedule_used(e: &mut Entry, new: (u64, u64)) {
    let m = sc_state_mut(e).refill_max as usize;
    if m == 0 { return; }
    let tail = refill_tail_val(e);
    if tail.0.saturating_add(tail.1) >= new.0 {
        // Merge overlapping/adjacent refill into tail.
        refill_set(e, sc_state_mut(e).refill_tail as usize, (tail.0, tail.1 + new.1));
    } else if refill_size(e) < m {
        refill_add_tail(e, new);
    } else {
        // Delay existing tail to merge (keeps total budget).
        refill_set(e, sc_state_mut(e).refill_tail as usize, (new.0.saturating_sub(tail.1), tail.1 + new.1));
    }
}

/// snip: keep sc_refills / refill times compatible with scheduler mirror.

#[inline(always)]
pub fn sc_live(sc_id: u64) -> bool {
    if sc_id < 0x1000 || (sc_id & 7) != 0 { return false; }
    let e = unsafe { &*(sc_id as *const crate::object::Entry) };
    e.magic == crate::object::ENTRY_MAGIC && e.live && e.ty == crate::object::ObjType::SchedContext
}

pub fn sc_bind(sc_id: u64, tid: usize) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let cur = sc_state_mut(&mut (*objs())[i]).tcb;
            if cur >= 0 && cur as usize != tid { return false; }
            sc_state_mut(&mut (*objs())[i]).tcb = tid as i32;
            true
        }
        _ => false,
    }
}

pub fn unbind_tcb_task(tid: usize) {
    if tid == 0 || tid >= crate::sched::task_count() { return; }
    let t = tid;
    for i in crate::object::live_entry_addrs() {
        let id = crate::object::obj_id_at(i);
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb && tcb_bound_tid(id) == t as i32 {
            tcb_set_tid(id, -1);
        }
    }
}

pub fn release_task_objects(tid: usize) {
    if tid == 0 || tid >= crate::sched::task_count() { return; }
    let t = tid;
    for i in crate::object::live_entry_addrs() {
        if !(*objs())[i].live { continue; }
        match (*objs())[i].ty {
            ObjType::SchedContext => {
                if sc_state_mut(&mut (*objs())[i]).tcb == t as i32 { sc_state_mut(&mut (*objs())[i]).tcb = -1; }
            }
            ObjType::Notification => {
                if ntfn_state_mut(&mut (*objs())[i]).bound_tcb == t as i32 { ntfn_state_mut(&mut (*objs())[i]).bound_tcb = -1; }
                let _nl = NOTIFY_LOCK.lock();
                ntfn_state_mut(&mut (*objs())[i]).q.remove(tid);
                if ntfn_state_mut(&mut (*objs())[i]).q.head() == 0 && ntfn_state_mut(&mut (*objs())[i]).state == NTFN_WAITING {
                    ntfn_state_mut(&mut (*objs())[i]).state = NTFN_IDLE;
                }
            }
            _ => {}
        }
    }
}

/// Unbind any TCB that has been bound to scheduling context `sc_id` (used by
/// seL4 finaliseCap(SchedContext) via schedContext_unbindAllTCBs).
pub fn sc_unbind_tcb_by_sc(sc_id: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            let t = sc_state_mut(&mut (*objs())[i]).tcb;
            sc_state_mut(&mut (*objs())[i]).tcb = -1;
            if t >= 0 && (t as usize) < crate::sched::task_count() {
                crate::sched::unbind_sc_from_task(t as usize);
            }
        }
    }
}

pub fn sc_unbind_task(tid: usize) -> u64 {
    if tid == 0 || tid >= crate::sched::task_count() { return 0; }
    for i in crate::object::live_entry_addrs() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
            && sc_state_mut(&mut (*objs())[i]).tcb == tid as i32
        {
            sc_state_mut(&mut (*objs())[i]).tcb = -1;
            return crate::object::obj_id_at(i);
        }
    }
    0
}

pub fn sc_bound_task(sc_id: u64) -> i32 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).tcb,
        _ => -1,
    }
}

pub fn sc_config(sc_id: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            Some((sc_state_mut(&mut (*objs())[i]).budget, sc_state_mut(&mut (*objs())[i]).period))
        }
        _ => None,
    }
}

pub fn sc_badge(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).badge,
        _ => 0,
    }
}

pub fn sc_set_badge(sc_id: u64, b: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext { sc_state_mut(&mut (*objs())[i]).badge = b; }
    }
}

pub fn sc_sporadic(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).sporadic,
        _ => false,
    }
}

pub fn sc_set_sporadic(sc_id: u64, v: bool) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext { sc_state_mut(&mut (*objs())[i]).sporadic = v; }
    }
}

pub fn sc_max_refills(sc_id: u64) -> u8 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).refill_max,
        _ => 0,
    }
}

pub fn sc_set_max_refills(sc_id: u64, n: u8) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext { sc_state_mut(&mut (*objs())[i]).refill_max = n; }
    }
}

pub fn sc_consumed(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).consumed,
        _ => 0,
    }
}

pub fn sc_take_consumed(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let c = sc_state_mut(&mut (*objs())[i]).consumed;
            sc_state_mut(&mut (*objs())[i]).consumed = 0;
            c
        }
        _ => 0,
    }
}

/// seL4 round-robin charge (`chargeBudget`/`commitTime` for `isRoundRobin`):
/// the two refills are HEAD (available budget) and TAIL (consumed); move `n`
/// ticks from head to tail and return `(head.rAmount, tail.rAmount)`.
pub fn sc_round_robin_charge(sc_id: u64, n: u64) -> (u64, u64) {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if sc_state_mut(e).period != 0 { return (0, 0); }
            let h = refill_head_val(e);
            let t = refill_tail_val(e);
            let mut head_amt = h.1;
            let mut tail_amt = t.1;
            if head_amt >= n {
                head_amt -= n;
                tail_amt += n;
            } else {
                // Round-robin refill check: head + tail is the full budget, so
                // a wrap refills the head from the tail first.
                let total = head_amt + tail_amt;
                if total >= n { head_amt = total - n; tail_amt = n; }
                else { head_amt = 0; tail_amt = total; }
            }
            sc_refill_set(e, sc_state_mut(e).refill_head as usize, (h.0, head_amt));
            sc_refill_set(e, sc_state_mut(e).refill_tail as usize, (t.0, tail_amt));
            (head_amt, tail_amt)
        }
        _ => (0, 0),
    }
}

pub fn sc_charge_consumed(sc_id: u64, n: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            sc_state_mut(&mut (*objs())[i]).consumed += n;
        }
    }
}

/// Bind an SC object to a notification object (seL4 SchedContext_Bind notification).
pub fn sc_bind_ntfn(sc_id: u64, ntfn_id: u64) -> bool {
    let si = match idx(sc_id) { Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => i, _ => return false };
    let ni = match idx(ntfn_id) { Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification => i, _ => return false };
    if sc_state_mut(&mut (*objs())[si]).tcb >= 0 || sc_state_mut(&mut (*objs())[si]).ntfn != 0 { return false; }
    if ntfn_state_mut(&mut (*objs())[ni]).sc != 0 { return false; }
    ntfn_state_mut(&mut (*objs())[ni]).sc = sc_id;
    sc_state_mut(&mut (*objs())[si]).ntfn = ntfn_id;
    true
}

pub fn sc_unbind_ntfn(sc_id: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            let ntfn = sc_state_mut(&mut (*objs())[i]).ntfn;
            sc_state_mut(&mut (*objs())[i]).ntfn = 0;
            if let Some(k) = idx(ntfn) {
                if (*objs())[k].live && (*objs())[k].ty == ObjType::Notification && ntfn_state_mut(&mut (*objs())[k]).sc == sc_id {
                    ntfn_state_mut(&mut (*objs())[k]).sc = 0;
                }
            }
        }
    }
}

pub fn sc_ntfn(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).ntfn,
        _ => 0,
    }
}

// ---- ASID pools / VSpace ASID binding / VCPU / IOPort ----

/// Create an ASID pool. The pool's 4 KiB `asid_map_t` array lives in the
/// object's own untyped memory at `phys` (zeroed = all slots free). The pool's
/// base ASID is recorded by `asid_pool_register_slot` in the kernel ASID table
/// (seL4 `x86KSASIDTable`), not in the object.
pub fn create_asid_pool(base_asid: u64, _phys: u64) -> Option<u64> {
    // Kernel-created pool (boot init pool): give it its own 4 KiB page from
    // the kernel metadata pool for the asid_map_t array (seL4 carves the pool
    // from untyped; the boot pool is created before user untyped is usable).
    let page = crate::arch::pa_to_va(crate::pmm::alloc_meta_contiguous(1)?);
    if !crate::object::asid_pool_register_obj(page, true) {
        crate::pmm::free_meta_or_frame(crate::arch::va_to_pa(page));
        return None;
    }
    crate::object::init_asid_pool_memory(page, base_asid);
    Some(page)
}

/// seL4 `performASIDControlInvocation`: the ASID pool is created inside the
/// caller's 4 KiB untyped page (the page becomes the pool object).
pub fn create_asid_pool_from_untyped(base_asid: u64, phys: u64) -> Option<u64> {
    // `phys` is the untyped page's kernel pointer (pptr).
    if phys == 0 { return None; }
    if !crate::object::asid_pool_register_obj(phys, false) { return None; }
    crate::object::init_asid_pool_memory(phys, base_asid);
    Some(phys)
}

/// Find the first free ASID pool table slot (seL4 `x86KSASIDTable[i] == NULL`).
/// A pool occupies its base index `base` in the ASID table (NUM_ASID_POOLS_BITS
/// entries). The root task's initial pool is registered at base 0 by boot.
pub fn asid_pool_find_free_slot() -> Option<u64> {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    for b in 0..n {
        let used = unsafe { (*ASID_TABLE.get())[b as usize] != 0 };
        if !used { return Some(b); }
    }
    None
}

/// Record that an AsidPool is installed in the ASID table at its base index.
/// The pool object itself carries its base in `asid_base`; nothing else to do.
/// seL4 `x86KSASIDTable`: for each pool base index (0..1<<NUM_ASID_POOLS_BITS)
/// the object id of the registered ASID pool (0 = none).
static ASID_TABLE: crate::sync::SyncCell<[u64; 8]> = crate::sync::SyncCell::new([0; 8]);

/// seL4 x86_64 `asid_map_t` (`include/arch/x86/arch/64/mode/object/
/// structures.bf`):
///   tagged_union asid_map type { tag asid_map_none 0; tag asid_map_vspace 1;
///                                tag asid_map_ept 2 }
///   block asid_map_vspace { field_high vspace_root 48; padding 14; field type 2 }
///   block asid_map_ept    { field_high ept_root    48; padding 14; field type 2 }
/// i.e. words[0] = (root48 << 16) | type, where root48 is the low 48 bits of
/// the kernel pointer (`field_high`, getter sign-extends bit 47). `type == 0`
/// (`asid_map_none`) means the ASID slot is free — there is no separate
/// occupied bit. The 512-entry array lives in the pool object's own untyped
/// memory (seL4 `asid_pool_t::array`).
pub const ASID_MAP_VSPACE: u8 = 1;
pub const ASID_MAP_EPT: u8 = 2;
pub const ASID_MAP_INVALID: u8 = 0;
const ASID_MAP_TYPE_MASK: u64 = 0x3;
const ASID_MAP_ROOT_SHIFT: u32 = 16;

#[inline]
fn asid_map_pack(ty: u8, root: u64) -> u64 {
    ((root & 0x0000_ffff_ffff_ffff) << ASID_MAP_ROOT_SHIFT) | (ty as u64 & ASID_MAP_TYPE_MASK)
}
#[inline]
fn asid_map_root(v: u64) -> u64 {
    // seL4 field_high(48) getter: sign-extend bit 47 back to 64 bits.
    let r = (v >> ASID_MAP_ROOT_SHIFT) & 0x0000_ffff_ffff_ffff;
    if r & (1 << 47) != 0 { r | 0xffff_0000_0000_0000 } else { r }
}

fn asid_pool_for_asid(asid: u64) -> Option<&'static mut [u64; crate::object::ASID_POOL_ENTRIES]> {
    let base_slot = (asid >> crate::abi::ASID_POOL_INDEX_BITS) as usize;
    let pool_id = asid_pool_at_base(base_slot as u64);
    if pool_id == 0 { return None; }
    crate::object::asid_pool_array_at(pool_id)
}

/// Record the type/root of the mapping assigned to `asid` (seL4
/// `performASIDPoolInvocation`: the caller already holds the VSpace/EPT root
/// page from the capability, so no object-list scan is needed).
pub fn asid_map_set(asid: u64, ty: u8, root: u64) {
    let slot = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    let pool_id = asid_pool_at_base(asid >> crate::abi::ASID_POOL_INDEX_BITS);
    if pool_id == 0 { return; }
    if let Some(arr) = crate::object::asid_pool_array_at(pool_id) {
        if slot < arr.len() {
            arr[slot] = asid_map_pack(ty, root);
        }
    }
}

/// seL4 findMapForASID: return `(type, root)` for an ASID's mapping. The ASID
/// table slot is only populated while the pool is live (cleared on pool
/// destroy), so index the pool page directly like seL4's `x86KSASIDTable`.
#[inline(always)]
pub fn asid_map_entry(asid: u64) -> (u8, u64) {
    let slot = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    let pool_id = asid_pool_at_base(asid >> crate::abi::ASID_POOL_INDEX_BITS);
    if pool_id == 0 { return (ASID_MAP_INVALID, 0); }
    let v = unsafe { core::ptr::read_volatile((pool_id as *const u64).add(slot)) };
    let ty = (v & ASID_MAP_TYPE_MASK) as u8;
    if ty == ASID_MAP_INVALID { (ASID_MAP_INVALID, 0) }
    else { (ty, asid_map_root(v)) }
}

/// seL4 findMapForASID / asid_map_get_type.
pub fn asid_map_type(asid: u64) -> u8 {
    let slot = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    let pool_id = asid_pool_at_base(asid >> crate::abi::ASID_POOL_INDEX_BITS);
    if pool_id == 0 { return ASID_MAP_INVALID; }
    match crate::object::asid_pool_array_at(pool_id) {
        Some(arr) if slot < arr.len() => (arr[slot] & ASID_MAP_TYPE_MASK) as u8,
        _ => ASID_MAP_INVALID,
    }
}

/// Clear the ASID table slot(s) pointing at pool `pool_id` (deleteASIDPool).
pub fn asid_pool_clear_slot(pool_id: u64) {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    unsafe {
        for b in 0..n {
            if (*ASID_TABLE.get())[b as usize] == pool_id {
                (*ASID_TABLE.get())[b as usize] = 0;
            }
        }
    }
}

/// seL4 performASIDControlInvocation: register the pool object at its base
/// index in the ASID table.
pub fn asid_pool_register_slot(pool_id: u64, base: u64) {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    if base >= n { return; }
    unsafe { (*ASID_TABLE.get())[base as usize] = pool_id; }
}

/// Base ASID (`base << ASID_POOL_INDEX_BITS`) of a live AsidPool object.
pub fn asid_pool_base_of(pool_id: u64) -> Option<u64> {
    if !crate::object::asid_pool_is_live(pool_id) { return None; }
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    for b in 0..n {
        if unsafe { (*ASID_TABLE.get())[b as usize] } == pool_id {
            return Some(b << crate::abi::ASID_POOL_INDEX_BITS);
        }
    }
    None
}

pub fn asid_pool_registered(pool_id: u64) -> bool {
    if !crate::object::asid_pool_is_live(pool_id) { return false; }
    let base = match asid_pool_base_of(pool_id) {
        Some(b) => b >> crate::abi::ASID_POOL_INDEX_BITS,
        None => return false,
    };
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    if base >= n { return false; }
    unsafe { (*ASID_TABLE.get())[base as usize] == pool_id }
}

/// ASID pool object registered at table index `base` (0 = empty).
#[inline(always)]
pub fn asid_pool_at_base(base: u64) -> u64 {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    if base >= n { return 0; }
    unsafe { (*ASID_TABLE.get())[base as usize] }
}

pub fn asid_pool_alloc(pool_id: u64) -> Option<u64> {
    if !crate::object::asid_pool_is_live(pool_id) { return None; }
    let base = asid_pool_base_of(pool_id)?;
    let arr = match crate::object::asid_pool_array_at(pool_id) { Some(a) => a, None => return None };
    // ASID 0 is asidInvalid in seL4: skip bit 0 of the first pool.
    for bit in 0..crate::object::ASID_POOL_ENTRIES {
        if base + bit as u64 == 0 { continue; }
        if arr[bit] & ASID_MAP_TYPE_MASK == 0 {
            // Reserve the slot with type=1 (vspace) until the caller installs
            // the real type/root via asid_map_set (seL4 performs the scan and
            // the install in one invocation without a visible intermediate).
            arr[bit] = ASID_MAP_VSPACE as u64;
            return Some(base + bit as u64);
        }
    }
    None
}

pub fn vspace_set_asid(vs_id: u64, asid: u64) {
    if let Some(root) = vspace_root(vs_id) {
        crate::object::vspace::root_meta_set(root, crate::object::vspace::VS_META_ASID, asid);
    }
}

pub fn vspace_get_asid(vs_id: u64) -> Option<u64> {
    vspace_root(vs_id).map(|root| {
        crate::object::vspace::root_meta_get(root, crate::object::vspace::VS_META_ASID)
    })
}

/// seL4 `performASIDPoolInvocation`: the pool owns `asid` (its bit is set in
/// the pool bitmap). The VSpace root page-table has no per-ASID state beyond
/// the VSpace object's `asid_used` field, which is set by the caller.
pub fn vspace_assign_pool(_root: u64, _pool_id: u64, _asid: u64) {}

/// seL4 `deleteASID` / `finaliseCap(VSpace)`: free the ASID in its pool
/// (the pool is the one whose base index matches the ASID's pool slot).
pub fn asid_pool_free(asid: u64) {
    if asid == 0 { return; }
    // seL4 deleteASID: only clear a slot whose asid_map type matches the
    // object being destroyed (a VSpace must not free an EPT's ASID slot).
    let ty = asid_map_type(asid);
    if ty == ASID_MAP_INVALID { return; }
    let slot = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    if let Some(arr) = asid_pool_for_asid(asid) {
        if slot < arr.len() { arr[slot] = 0; }
    }
}

/// seL4 `deleteASID(asid, vspace)`: clear the slot only if it still maps
/// `vspace` (type == asid_map_vspace and the stored root equals `vspace`).
pub fn asid_pool_free_for(asid: u64, vspace: u64) {
    if asid == 0 || vspace == 0 { return; }
    let (ty, root) = asid_map_entry(asid);
    if ty != ASID_MAP_VSPACE || root != vspace { return; }
    let slot = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    if let Some(arr) = asid_pool_for_asid(asid) {
        if slot < arr.len() { arr[slot] = 0; }
    }
}

/// seL4 `deleteASID`: free the VSpace's ASID (if any) and clear the binding.
pub fn vspace_free_asid(vs_id: u64) {
    if let Some(asid) = vspace_get_asid(vs_id) {
        if asid != 0 {
            // seL4 deleteASID(asid, vspace): only clear the slot if it still
            // maps this VSpace root (type == asid_map_vspace and root equal).
            if let Some(root) = vspace_root(vs_id) {
                asid_pool_free_for(asid, root);
            } else {
                asid_pool_free(asid);
            }
            vspace_set_asid(vs_id, 0);
        }
    }
}

/// seL4 `x86KSAllocatedIOPorts`: 65536 bits, 1024 u64 words, protected by the BKL.
static IOPORT_BITMAP: crate::sync::SyncCell<[u64; 1024]> =
    crate::sync::SyncCell::new([0u64; 1024]);

#[inline]
fn ioport_words() -> &'static mut [u64; 1024] { unsafe { &mut *IOPORT_BITMAP.get() } }

fn ioport_mask(lo: u64, hi: u64) -> u64 {
    // bits lo..=hi, both in 0..64
    let width = hi - lo + 1;
    if width >= 64 { u64::MAX } else { ((1u64 << width) - 1) << lo }
}

/// seL4 `isIOPortRangeFree`: true if no port in [first, last] is allocated.
pub fn ioport_range_free(first: u64, last: u64) -> bool {
    if first > last || last > 0xffff { return false; }
    let words = ioport_words();
    let low_word = (first >> 6) as usize;
    let high_word = (last >> 6) as usize;
    let low_index = first & 63;
    let high_index = last & 63;
    if low_word == high_word {
        return (words[low_word] & ioport_mask(low_index, high_index)) == 0;
    }
    if (words[low_word] & ioport_mask(low_index, 63)) != 0 { return false; }
    for w in (low_word + 1)..high_word {
        if words[w] != 0 { return false; }
    }
    (words[high_word] & ioport_mask(0, high_index)) == 0
}

/// seL4 `setIOPortMask`: mark/unmark [first, last] allocated.
pub fn ioport_set_range(first: u64, last: u64, set: bool) {
    if first > last || last > 0xffff { return; }
    let words = ioport_words();
    let low_word = (first >> 6) as usize;
    let high_word = (last >> 6) as usize;
    let low_index = first & 63;
    let high_index = last & 63;
    if low_word == high_word {
        let m = ioport_mask(low_index, high_index);
        if set { words[low_word] |= m; } else { words[low_word] &= !m; }
        return;
    }
    let m = ioport_mask(low_index, 63);
    if set { words[low_word] |= m; } else { words[low_word] &= !m; }
    for w in (low_word + 1)..high_word {
        words[w] = if set { u64::MAX } else { 0 };
    }
    let m = ioport_mask(0, high_index);
    if set { words[high_word] |= m; } else { words[high_word] &= !m; }
}

/// seL4 `ensurePortOperationAllowed`: [start, start+size) inside the cap range.
pub fn ioport_operation_allowed(id: u64, start: u64, size: u64) -> bool {
    match ioport_range(id) {
        Some((f, l)) => start >= f && start + size - 1 <= l,
        None => false,
    }
}

pub fn create_ioport(first: u64, last: u64) -> Option<u64> {
    crate::object::ioport_register(first, last)
}

/// seL4 VCPU_SetTCB: the bound TCB pointer lives in the VCPU object's own
/// state (vmm Vcpu.bound_tcb), not in the object table.
pub fn vcpu_set_tcb(vcpu_id: u64, tcb_id: u64) -> bool {
    if let Some(i) = idx(vcpu_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu {
            if let Some(h) = vcpu_handle(vcpu_id) {
                return crate::vmm::set_tcb(h, tcb_id);
            }
            return true;
        }
    }
    false
}

pub fn vcpu_tcb(vcpu_id: u64) -> u64 {
    match idx(vcpu_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu => {
            vcpu_handle(vcpu_id).and_then(|h| crate::vmm::get_tcb(h)).unwrap_or(0)
        }
        _ => 0,
    }
}

/// Phys address of an EPT PML4 object page (seL4 cap_ept_pml4_cap base ptr).
pub fn ept_pml4_pa(id: u64) -> Option<u64> {
    if crate::object::ept_kind_of(id) == Some(crate::object::EptKind::Pml4) { Some(crate::arch::va_to_pa(id)) } else { None }
}

/// Phys address of a VCPU object's bound TCB? helper for task lookup.
pub fn task_of_vcpu(vcpu_id: u64) -> Option<usize> {
    let t = vcpu_tcb(vcpu_id);
    if t == 0 { return None; }
    let tid = tcb_bound_tid(t);
    if tid > 0 && (tid as usize) < crate::sched::task_count() { Some(tid as usize) } else { None }
}

/// Generic VCPU register access for the x86 ReadVMCS/WriteVMCS invocations.
/// x86 uses VMCS field access; aarch64 uses the seL4 VCPUReg ABI
/// (`ARMVCPU_ReadReg`/`WriteReg`) and has no VMCS invocation.
pub fn vcpu_vmread(vcpu_id: u64, field: u64) -> Option<u64> {
    let h = vcpu_handle(vcpu_id)?;
    #[cfg(target_arch = "x86_64")]
    { crate::vmm::vmread_field(h, field as u32) }
    #[cfg(target_arch = "aarch64")]
    { crate::vmm::vcpu_read_reg(h, field as u32) }
    #[cfg(target_arch = "riscv64")]
    { let _ = (h, field); None }
}

pub fn vcpu_vmwrite(vcpu_id: u64, field: u64, val: u64) -> bool {
    let Some(h) = vcpu_handle(vcpu_id) else { return false };
    #[cfg(target_arch = "x86_64")]
    { crate::vmm::vmwrite_field(h, field as u32, val) }
    #[cfg(target_arch = "aarch64")]
    { crate::vmm::vcpu_write_reg(h, field as u32, val) }
    #[cfg(target_arch = "riscv64")]
    { let _ = (h, field, val); false }
}

/// TCB-bound VCPU object id (seL4 tcbArch.tcbVCPU).


/// EPT PML4 object id recorded on a TCB via TCB_SetEPTRoot.


/// I/O port capability range (first, last).
pub fn ioport_range(id: u64) -> Option<(u64, u64)> {
    crate::object::ioport_lookup(id)
}

/// Create an IOSpace object (seL4 master_iospace_cap / IOMMU DMA domain): the
/// backing I/O page-table root is allocated by the arch IOMMU module.
pub fn create_iospace() -> Option<u64> {
    // seL4 master_iospace_cap: the VT-d root table is kernel-global state
    // (x86KSvtdRootTable); the master capability is CapData (0, 0) over it.
    let root = crate::vmm::iommu_create()?;
    Some(root)
}

pub fn iospace_root(id: u64) -> Option<u64> {
    if crate::object::iospace_is_live(id) { Some(id) } else { None }
}

/// True when `pa` (a physical page address derived from an EPT entry) is the
/// backing page of a live explicit EPT table object. The EPT registry is keyed
/// by the object id (kernel pointer), so convert here (seL4 paddr→pptr).
pub fn ept_table_is_object(pa: u64) -> bool {
    crate::object::ept_table_is_object_raw(crate::arch::pa_to_va(pa))
}

pub fn ept_table_pa(id: u64) -> Option<u64> {
    if crate::object::ept_kind_of(id).is_some() { Some(crate::arch::va_to_pa(id)) } else { None }
}

/// Clear pending IPC state on an unbound TCB (seL4 suspend/cancelIPC).
pub fn tcb_clear_ipc_state(tcb_id: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
            tcb_set_fault(tcb_id, FaultInfo::null());
        }
    }
}

/// seL4 `schedContext_unbindReply`: clear the reply object field of replies
/// owned by this SC (an SC is bound to a reply while donated).
pub fn sc_unbind_replies(sc_id: u64) {
    // seL4 schedContext_unbindReply(sc): only the head reply carries replySC.
    if let Some(sc) = crate::object::sc_state_of(sc_id) {
        let head = sc.reply;
        if head != 0 {
            crate::object::reply_state_at(head).sc = 0;
            sc.reply = 0;
        }
    }
}

/// seL4 `schedContext_completeYieldTo`: nothing to clear in the side table;
/// the target's yield flag lives in the task. Drop any task's sc_yield_from
/// pointing at this SC.
pub fn sc_complete_yield_to(sc_id: u64) {
    for tid in 1..crate::sched::task_count() {
        let t = crate::sched::task_mut(tid);
        if t.sc_obj == sc_id { t.sc_yield_from = -1; }
    }
}

/// seL4 `sc_released`: the SC is active (has a refill ready) so it can be bound
/// to a blocked TCB. A configured SC with a budget is considered released.
pub fn sc_released(sc_id: u64) -> bool {
    sc_released_for_tcb(sc_id, 0)
}

/// seL4 `refill_update(period, budget, max_refills)`: update an active SC's
/// period/budget/max_refills while preserving its current refill list/phase.
pub fn sc_update_refill_params(sc_id: u64, budget: u64, period: u64, max_refills: u8) -> bool {
    let now = crate::clock::now();
    if sc_refill_update(sc_id, budget, period, max_refills, now) { return true; }
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            sc_configure_refills(sc_id, budget, period, max_refills)
        }
        _ => false,
    }
}

/// seL4 `target->scCore = core`: record which core the SC is bound to.
pub fn sc_set_core(sc_id: u64, core: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            sc_state_mut(&mut (*objs())[i]).core = core as u8;
        }
    }
}
pub fn sc_core(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => sc_state_mut(&mut (*objs())[i]).core as u64,
        _ => 0,
    }
}

/// seL4 `sc_released(sc)` evaluated for the TCB currently attached to `sc_id`:
/// the SC is schedulable (has budget) and its head refill has remaining budget.
pub fn sc_released_for_tcb(sc_id: u64, tid: usize) -> bool {
    let _ = tid;
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if sc_state_mut(e).refill_max == 0 { return false; }
            let h = refill_head_val(e);
            // seL4 sc_released: refill_ready (head rTime <= now) and sufficient
            // (head has at least MIN_BUDGET); round-robin is always ready.
            if sc_state_mut(e).period == 0 { h.1 > 0 || sc_state_mut(e).budget > 0 } else { h.0 <= crate::clock::now() && h.1 > 0 }
        }
        _ => false,
    }
}

/// Object id of the VSpace whose ASID equals `asid` (0 if none). Used to
/// resolve the parent VSpace of a mapped PageTable/Frame cap: seL4 stores the
/// ASID in the cap and finds the root through the ASID table.
pub fn vspace_by_asid(asid: u64) -> u64 {
    if asid == 0 { return 0; }
    for i in crate::object::live_entry_addrs() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::VSpace
            && crate::object::vspace::root_meta_get(e.frame, crate::object::vspace::VS_META_ASID) == asid
        {
            return crate::object::obj_id_at(i);
        }
    }
    0
}

/// Resolve the VSpace object id for a capability that stores a VSpace ASID
/// (seL4 findVSpaceForASID). easyos caps store the ASID in the cap payload.
pub fn mapped_vs_id(cap: &crate::cap::Cap) -> u64 {
    match cap.cap_type() {
        crate::cap::captype::FRAME => vspace_by_asid(cap.frame_mapped_asid()),
        crate::cap::captype::PAGE_TABLE | crate::cap::captype::PAGE_DIRECTORY
        | crate::cap::captype::PDPT => vspace_by_asid(cap.page_table_mapped_asid()),
        crate::cap::captype::IO_PAGE_TABLE => vspace_by_asid(cap.io_page_table_ioasid()),
        _ => 0,
    }
}

/// EPT PML4 object id whose assigned ASID equals `asid` (seL4
/// findEPTForASID: walk the ASID map asid_map_ept -> ept_root).
pub fn ept_pml4_by_asid(asid: u64) -> u64 {
    if asid == 0 { return 0; }
    let mut found = 0u64;
    crate::object::ept_for_each(|pa, kind| {
        if found == 0 && kind == crate::object::EptKind::Pml4
            && crate::object::vspace::root_meta_get(pa, crate::object::vspace::VS_META_ASID) == asid
        {
            found = pa;
        }
    });
    found
}

/// Resolve an EPT cap payload value to the EPT PML4 object id: first as an
/// ASID (seL4 `asid_map_ept`), otherwise as the low 16 bits of the object id
/// (easyos compatibility for caps that were never ASID-assigned).
pub fn ept_pml4_by_ref(v: u64) -> u64 {
    let by_asid = ept_pml4_by_asid(v);
    if by_asid != 0 { return by_asid; }
    let mut found = 0u64;
    crate::object::ept_for_each(|pa, kind| {
        if found == 0 && kind == crate::object::EptKind::Pml4 && (pa & 0xffff) == (v & 0xffff) {
            found = pa;
        }
    });
    found
}

/// Assign the ASID to an EPT PML4 object (performASIDPoolInvocation for EPT).
pub fn ept_set_asid(id: u64, asid: u64) {
    if crate::object::ept_kind_of(id) == Some(crate::object::EptKind::Pml4) {
        crate::object::vspace::root_meta_set(id, crate::object::vspace::VS_META_ASID, asid);
    }
}
