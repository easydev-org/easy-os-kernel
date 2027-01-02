//! Object subsystem: lifecycle / revocation / finalisation.
#![allow(dead_code)]

use super::*;
use crate::pmm;

/// seL4 `cteRevoke` on one slot: walk the MDB list starting at the slot's
/// `mdbNext`, deleting every entry that `isMDBParentOf(slot, child)` accepts.
/// Returns the number of descendant capabilities removed. The capability at
/// `root` itself is kept (as required by seL4).
pub fn revoke_mdb_subtree(tid: usize, root: crate::cspace::SlotRef) -> usize {
    use crate::cspace::cte_to_slot;
    let mut n = 0usize;
    // seL4 cteRevoke loop: always re-read the slot's mdbNext because deleting
    // the child updates the list.
    // seL4 cteRevoke has no iteration cap: each iteration unlinks one MDB
    // child, so the list strictly shrinks and the loop terminates when the
    // next entry is no longer a child.
    // Resolve the root and child capability tables/CTEs directly (seL4
    // `CTE_PTR` arithmetic): avoid repeated cnode_table lookups and
    // SlotRef::cap/cnode_table_ref round-trips per revocation step.
    let root_tid = if root.cnode_id == 0 { tid } else { 0 };
    let root_tbl = match crate::cspace::cnode_table_ref(root_tid, root.cnode_id) {
        Some(t) => t,
        None => return 0,
    };
    let root_cap0 = root_tbl.get_raw(root.index);
    loop {
        let next_tok = root_tbl.mdb(root.index).next();
        if next_tok == 0 { break; }
        let child = cte_to_slot(next_tok);
        let child_tid = if child.cnode_id == 0 { tid } else { 0 };
        let child_tbl = match crate::cspace::cnode_table(child_tid, child.cnode_id) {
            Some(t) => t,
            None => break,
        };
        let ccap = child_tbl.get_raw(child.index);
        if ccap.is_null() { break; }
        let cmdb = child_tbl.mdb(child.index);
        if !crate::cspace::is_mdb_parent_of(&root_cap0, root_tbl.mdb(root.index).revocable(),
                                         &ccap, cmdb.first_badged()) { break; }
        // seL4 cteDelete(child, true): isFinalCapability + emptySlot on the
        // already-resolved child CTE (no repeated table lookups).
        let is_final = {
            let prev = cmdb.prev();
            let mut f = true;
            if prev != 0 {
                let ps = cte_to_slot(prev);
                let pt = if ps.cnode_id == 0 { tid } else { 0 };
                if let Some(ptbl) = crate::cspace::cnode_table_ref(pt, ps.cnode_id) {
                    if crate::cspace::same_object_as(&ptbl.get_raw(ps.index), &ccap) { f = false; }
                }
            }
            if f {
                let next = cmdb.next();
                if next != 0 {
                    let ns = cte_to_slot(next);
                    let nt = if ns.cnode_id == 0 { tid } else { 0 };
                    if let Some(ntbl) = crate::cspace::cnode_table_ref(nt, ns.cnode_id) {
                        f = !crate::cspace::same_object_as(&ccap, &ntbl.get_raw(ns.index));
                    }
                }
            }
            f
        };
        // unlink the child CTE from the MDB (seL4 emptySlot) in place.
        {
            let prev = cmdb.prev();
            let next = cmdb.next();
            if prev != 0 {
                let ps = cte_to_slot(prev);
                let ptid = if ps.cnode_id == 0 { tid } else { 0 };
                if let Some(ptbl) = crate::cspace::cnode_table(ptid, ps.cnode_id) {
                    let pm = ptbl.mdb(ps.index);
                    ptbl.set_mdb(ps.index, pm.set_next(next));
                }
            }
            if next != 0 {
                let ns = cte_to_slot(next);
                let ntid = if ns.cnode_id == 0 { tid } else { 0 };
                if let Some(ntbl) = crate::cspace::cnode_table(ntid, ns.cnode_id) {
                    let nm = ntbl.mdb(ns.index);
                    ntbl.set_mdb(ns.index, nm.set_prev(prev).set_first_badged(nm.first_badged() || cmdb.first_badged()));
                }
            }
            child_tbl.set_slot(child.index, crate::cap::Cap::null());
            child_tbl.set_mdb(child.index, crate::cap::MdbNode::NULL);
        }
        let removed = ccap;
        if !removed.is_null() {
            let embedded = matches!(removed.kind(), crate::cap::ObjKind::Tcb(_) | crate::cap::ObjKind::CNode(_) | crate::cap::ObjKind::Zombie(_));
            if !embedded {
                crate::syscall::finalise_cap(removed, is_final);
            } else if is_final {
                crate::syscall::finalise_cap_value(removed, true, child_tid);
            }
            n += 1;
        }
    }
    n
}

/// Remove capability instance `root` and its whole derivation subtree from
/// every capability table (seL4 MDB revoke across CSpace trees).
pub fn revoke_cap_subtree(tid: usize, root: crate::cspace::SlotRef) -> usize {
    revoke_mdb_subtree(tid, root)
}

/// seL4 `cteRevoke` + finalise for an invocation slot.
pub fn revoke_and_finalise(tid: usize, root: crate::cspace::SlotRef) -> usize {
    revoke_mdb_subtree(tid, root)
}

/// seL4 `finaliseCap` for a leaf object (Frame / PageTable) whose capability
/// being deleted is the final reference (`isFinalCapability` said no MDB
/// neighbour refers to the same object; TCB embedded slots are MDB CTEs).
/// Tear the object down without any global capability sweep: seL4 has no
/// such sweep (the MDB owns revocation).
pub fn destroy_leaf_final(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    // seL4 finaliseCap(frame): the Frame has no object state; nothing to tear
    // down except returning a kernel-owned PMM frame (e.g. bootinfo/ipcbuf
    // frames the kernel allocated itself). Guest frames live in an untyped.
    destroy_frame_final_locked(id);
    if let Some((_level, borrowed, freeable)) = crate::object::pagetable_unregister(id) {
        if !borrowed && freeable { pmm::free_meta_or_frame(crate::arch::va_to_pa(id)); }
        return 0;
    }
    // Non-leaf kinds keep the full teardown path.
    drop(_bkl);
    destroy(id)
}

/// seL4 Arch_finaliseCap(frame) object teardown: unregister and return the
/// frame page to the PMM (the capability's own mapping was already removed by
/// finalise_mapping). No registry probing and no capability scan.
#[inline]
pub fn destroy_frame_final(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    destroy_frame_final_locked(id);
    0
}

/// Lock held: return a kernel-owned RAM frame (bootinfo / ipcbuf / extra
/// bootinfo pages, i.e. what `create_frame_at(.., pmm_owned=true)` recorded)
/// to the PMM. Guest frames carved from an untyped are not in this list and
/// need no teardown (seL4: Frame object == the physical page itself).
fn destroy_frame_final_locked(id: u64) {
    let pa = crate::arch::va_to_pa(id);
    if let Some(size) = crate::object::kernel_frame_unregister(pa) {
        let pages = core::cmp::max(1, (size / pmm::FRAME_SIZE as u64) as usize);
        for p in 0..pages {
            pmm::free_frame(pa + (p * pmm::FRAME_SIZE) as u64);
        }
    }
}

/// seL4 Arch_finaliseCap(page table) object teardown.
#[inline]
pub fn destroy_pagetable_final(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    if let Some((_level, borrowed, freeable)) = crate::object::pagetable_unregister(id) {
        if !borrowed && freeable { pmm::free_meta_or_frame(crate::arch::va_to_pa(id)); }
    }
    0
}

/// seL4 `slotCapLongRunningDelete(cte_t *slot)`: a capability whose final
/// reference (`isFinalCapability`, MDB neighbours only) is a TCB or CNode (or
/// a zombie) is still being deleted and cannot be installed as a thread's
/// CSpace/VSpace root.
pub fn slot_cap_long_running_delete(tid: usize, slot: crate::cspace::SlotRef) -> bool {
    let cap = slot.cap(tid);
    if cap.is_null() { return false; }
    if !crate::cspace::is_final_capability(tid, slot) { return false; }
    matches!(cap.kind(),
        crate::cap::ObjKind::Zombie(_) | crate::cap::ObjKind::Tcb(_) | crate::cap::ObjKind::CNode(_))
}

/// Destroy an object: mark it dead, free its backing frames and revoke every
/// capability referencing it. Returns the number of capabilities revoked.
///
/// Dispatch by `ObjType` for Entry-backed objects (the `Entry` record lives in
/// the object's own memory, so `idx(id)` is O(1) and no registry probing or
/// global scan is needed); only side-table objects (Frame / PageTable /
/// Endpoint / Reply / CNode / ASID pool / IOMMU / EPT / IRQ / IO port) go
/// through the registry probes. The hot kinds (Tcb, Notification, VSpace,
/// SchedContext) are matched first.
pub fn destroy(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    if let Some(i) = idx(id) {
        let ty = (*objs())[i].ty;
        if (*objs())[i].live {
            return match ty {
                ObjType::Tcb | ObjType::Notification | ObjType::VSpace
                | ObjType::SchedContext | ObjType::Vcpu => destroy_entry_obj(i, ty),
                _ => destroy_registry(id),
            };
        }
    }
    destroy_registry(id)
}

/// Typed teardown: the caller's capability already carries the object kind
/// (seL4 `finaliseCap` switches on `cap_get_capType`), so the common registry
/// kinds are torn down directly without probing the other object registries.
pub fn destroy_by_kind(id: u64, kind: crate::cap::ObjKind) -> usize {
    use crate::cap::ObjKind;
    match kind {
        ObjKind::Frame(_) => {
            let _bkl = crate::sync::BKL.lock();
            destroy_frame_final_locked(id);
            0
        }
        ObjKind::PageTable(_) => {
            let _bkl = crate::sync::BKL.lock();
            if let Some((_level, borrowed, freeable)) = crate::object::pagetable_unregister(id) {
                if !borrowed && freeable { pmm::free_meta_or_frame(crate::arch::va_to_pa(id)); }
            }
            0
        }
        ObjKind::Endpoint(_) => {
            let _bkl = crate::sync::BKL.lock();
            let q = ep_queue_at(id);
            if !q.senders.is_empty() || !q.receivers.is_empty() {
                crate::sched::abort_endpoint_waiters(q);
            }
            0
        }
        ObjKind::Reply(_) => {
            let _bkl = crate::sync::BKL.lock();
            let target = reply_state_at(id).to();
            if target >= 0 && (target as usize) < crate::sched::task_count() {
                crate::sched::cancel_reply_target(target as usize, id);
            }
            0
        }
        ObjKind::CNode(_) => {
            let _bkl = crate::sync::BKL.lock();
            crate::object::cnode_remove(id);
            0
        }
        // IOPort object ids are registry ids (ioport_register), not Entry
        // pointers: `destroy(id)` would dereference `id` as an Entry in
        // `idx(id)` (#GP). Tear the registry entry down directly.
        ObjKind::IoPort(_) => {
            let _bkl = crate::sync::BKL.lock();
            destroy_registry(id)
        }
        _ => destroy(id),
    }
}

/// Destroy an Entry-backed object (`i` = Entry address, `ty` = object type).
/// All hot object teardown in one place with no global capability scan and no
/// per-address-space frame sweep: seL4 `finaliseCap` only touches the object's
/// own state (cap mappings are detached from the capability in
/// `finalise_mapping`).
fn destroy_entry_obj(i: usize, ty: ObjType) -> usize {
    let id = crate::object::obj_id_at(i);
    let (frame, region_len, from_untyped, is_dev, dead_fsize) = {
        let e = &mut (*objs())[i];
        let f = e.frame;
        let rl = e.mmio_len;
        let fu = entry_from_untyped(e);
        let dev = e.device;
        let dfs = e.mmio_len;
        if ty == ObjType::VSpace {
            crate::object::vspace_free_asid(id);
        }
        (f, rl, fu, dev, dfs)
    };
    match ty {
        ObjType::Tcb => {
            let bound = tcb_bound_tid(id);
            if bound > 0 && (bound as usize) < crate::sched::task_count() {
                let tid = bound as usize;
                let _ = crate::sched::kill_task(tid);
                crate::sched::detach_task_slot(tid);
            }
            crate::object::tcb_cte_unregister(frame);
        }
        ObjType::Notification => {
            crate::extension::timer_notify::cancel(id);
            // seL4 finaliseCap(notification) -> schedContextMaybeUnbindNtfn,
            // unbindMaybeNotification, cancelAllSignals. The notification's
            // own wait queue is the only place waiters are linked (no TCB
            // scan needed); an idle notification skips the IRQ-table scan and
            // the scheduler lock entirely.
            let (bound, sc, state) = {
                let st = ntfn_state_mut(&mut (*objs())[i]);
                (st.bound_tcb, st.sc, st.state)
            };
            if sc != 0 { crate::object::sc_unbind_ntfn(sc); }
            if state != crate::object::NTFN_IDLE || bound >= 0 {
                crate::object::unbind_notification_irq(id);
                crate::sched::abort_notification_waiters(id);
            }
            if bound >= 0 {
                let t = bound as usize;
                if t > 0 && t < crate::sched::task_count() {
                    let tk = crate::sched::task_mut(t);
                    if tk.bound_ntfn == id { tk.bound_ntfn = 0; }
                }
            }
        }
        ObjType::VSpace => {
            if frame != 0 {
                // Flush/stall remote cores still running this address space
                // BEFORE releasing its page-table frames (A68/B12).
                crate::sched::stall_and_shootdown_vspace(frame);
                crate::sched::detach_vspace(frame);
                crate::arch::free_user_space(frame);
                forget_vspace(frame);
            }
        }
        ObjType::SchedContext => {
            let bound = sc_state_mut(&mut (*objs())[i]).tcb;
            if bound > 0 && (bound as usize) < crate::sched::task_count() {
                crate::sched::unbind_sc_from_task(bound as usize);
            }
            crate::object::sc_unbind_ntfn(id);
            crate::object::sc_unbind_replies(id);
            crate::object::sc_complete_yield_to(id);
            for k in crate::object::live_entry_addrs() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb
                    && tcb_sc(crate::object::obj_id_at(k)) == id {
                    tcb_set_sc(crate::object::obj_id_at(k), 0);
                }
            }
        }
        _ => {}
    }
    free_obj_slot(i);
    (*objs())[i].frame = 0;
    // Device (MMIO) memory and untyped-carved non-frame objects own no PMM
    // frame to release (seL4 finaliseCap has no such sweep either).
    if is_dev || from_untyped {
        let _ = (region_len, dead_fsize);
        return 0;
    }
    // Kernel-created (non-untyped) Entry-backed objects: release the backing
    // frame to the PMM.
    match ty {
        ObjType::SchedContext => {
            if frame != 0 { pmm::free_meta_or_frame(crate::arch::va_to_pa(frame)); }
        }
        _ => {
            if frame != 0 { pmm::free_frame(crate::arch::va_to_pa(frame)); }
        }
    }
    0
}

/// Registry-backed (side-table) object teardown (Frame / PageTable /
/// Endpoint / Reply / CNode / IRQ / IOMMU / EPT / ASID pool / ...).
fn destroy_registry(id: u64) -> usize {
    // Frame / PageTable / CNode are the common untyped-carved objects; probe
    // them first (their registries are the hot ones).
    // seL4 finaliseCap(frame): no object state; only kernel-owned PMM frames
    // (bootinfo/ipcbuf/extra bootinfo) are returned to the PMM. Guest frames
    // carved from an untyped are not kernel frames and must NOT be freed here.
    if crate::object::is_kernel_frame(crate::arch::va_to_pa(id)) {
        destroy_frame_final_locked(id);
        return 0;
    }
    if let Some((_level, borrowed, freeable)) = crate::object::pagetable_unregister(id) {
        if !borrowed && freeable { pmm::free_meta_or_frame(crate::arch::va_to_pa(id)); }
        return 0;
    }
    if crate::object::cnode_remove(id) {
        return 0;
    }
    // seL4 deletedIRQHandler: the IRQ handler object id is the IRQ line, so
    // clear that line's IRQ state directly instead of scanning all 256 lines.
    if id < 256 {
        let irq = id as u8;
        let st = crate::object::irq_state_mut(irq);
        if st.handler_obj == id && st.active {
            st.handler_obj = 0;
            st.notif = 0;
            st.active = false;
            st.ioapic = 255;
            st.pin = 255;
            return 0;
        }
    }
    if let Some((first, last)) = crate::object::ioport_unregister(id) {
        #[cfg(target_arch = "x86_64")]
        for k in crate::object::live_entry_addrs() {
            if (*objs())[k].live && (*objs())[k].ty == ObjType::Vcpu {
                let h = (*objs())[k].frame;
                if h != 0 { let _ = crate::vmm::set_io_bitmap(h, first as u16, last as u16, true); }
            }
        }
        crate::object::ioport_set_range(first, last, false);
        return 0;
    }
    if crate::object::iopt_unregister(id) {
        unsafe { core::ptr::write_bytes(id as *mut u8, 0, 4096) };
        return 0;
    }
    if let Some(kind) = crate::object::ept_unregister(id) {
        if kind == crate::object::EptKind::Pml4 {
            let ept_asid = crate::object::vspace::root_meta_get(id, crate::object::vspace::VS_META_ASID);
            if ept_asid != 0 {
                // seL4 deleteASID(asid, vspace) requires matching root.
                let (ty, root) = crate::object::asid_map_entry(ept_asid);
                if ty == crate::object::ASID_MAP_EPT && root == id {
                    crate::object::asid_pool_free(ept_asid);
                }
                crate::object::vspace::root_meta_set(id, crate::object::vspace::VS_META_ASID, 0);
            }
            crate::vmm::ept_destroy_children(id);
            for k in crate::object::live_entry_addrs() {
                if (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb {
                    let tcb = crate::object::obj_id_at(k);
                    if tcb_vcpu_ept(tcb) == id { tcb_set_vcpu_ept(tcb, 0); }
                }
            }
            #[cfg(target_arch = "x86_64")]
            for k in crate::object::live_entry_addrs() {
                if (*objs())[k].live && (*objs())[k].ty == ObjType::Vcpu {
                    let h = (*objs())[k].frame;
                    if h != 0 && crate::vmm::eptp_root_pa(h) == Some(crate::arch::va_to_pa(id)) { crate::vmm::clear_eptp(h); }
                }
            }
        } else {
            unsafe { core::ptr::write_bytes(id as *mut u8, 0, 4096) };
        }
        return 0;
    }
    if let Some(freeable) = crate::object::asid_pool_unregister_obj(id) {
        crate::object::asid_pool_clear_slot(id);
        if freeable { pmm::free_meta_or_frame(crate::arch::va_to_pa(id)); }
        return 0;
    }
    // Unknown object id: nothing to do (seL4 finaliseCap on an untyped is a
    // no-op; children are only revoked by CNode_Revoke).
    0
}
