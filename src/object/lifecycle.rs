//! Object subsystem: lifecycle / revocation / finalisation.
#![allow(dead_code)]

use super::*;
use crate::pmm;

/// Read/write a TCB object's embedded CNode slot from its untyped memory.
#[inline]
pub(crate) fn tcb_slot_by_base(base: u64, slot: usize) -> crate::cap::Cap {
    if base == 0 || slot >= crate::cap::TCB_CNODE_SLOTS { return crate::cap::EMPTY_CAP; }
    unsafe { (*(base as *const crate::cap::Cte).add(slot)).cap }
}
#[inline]
pub(crate) fn tcb_set_slot_by_base(base: u64, slot: usize, cap: crate::cap::Cap) {
    if base == 0 || slot >= crate::cap::TCB_CNODE_SLOTS { return; }
    unsafe { (*(base as *mut crate::cap::Cte).add(slot)).cap = cap; }
}
#[inline]
pub(crate) fn tcb_cte_by_base(base: u64, slot: usize) -> Option<&'static mut crate::cap::Cte> {
    if base == 0 || slot >= crate::cap::TCB_CNODE_SLOTS { return None; }
    Some(unsafe { &mut *(base as *mut crate::cap::Cte).add(slot) })
}

/// seL4 `cteRevoke` on one slot: walk the MDB list starting at the slot's
/// `mdbNext`, deleting every entry that `isMDBParentOf(slot, child)` accepts.
/// Returns the number of descendant capabilities removed. The capability at
/// `root` itself is kept (as required by seL4).
pub fn revoke_mdb_subtree(tid: usize, root: crate::cspace::SlotRef) -> usize {
    use crate::cspace::{cte_to_slot, empty_slot, SlotRef};
    let mut cleared: alloc::vec::Vec<SlotRef> = alloc::vec::Vec::new();
    let mut n = 0usize;
    // seL4 cteRevoke loop: always re-read the slot's mdbNext because deleting
    // the child updates the list.
    let mut guard = 0u64;
    loop {
        guard += 1;
        if guard > 1_000_000 { break; }
        let next_tok = match crate::cspace::cnode_table_ref(tid, root.cnode_id) {
            Some(t) => t.mdb(root.index).next(),
            None => break,
        };
        if next_tok == 0 { break; }
        let child = cte_to_slot(next_tok);
        let ccap = child.cap(tid);
        if ccap.is_null() { break; }
        if !crate::cspace::slot_is_mdb_parent_of(tid, root, child) { break; }
        // seL4 cteDelete(child, true): finalise the descendant capability
        // (while it is still MDB-linked), then unlink it from the MDB.
        let is_final = crate::cspace::is_final_capability(tid, child);
        let removed = empty_slot(tid, child);
        if !removed.is_null() {
            cleared.push(child);
            let embedded = matches!(removed.kind(), crate::cap::ObjKind::Tcb(_) | crate::cap::ObjKind::CNode(_) | crate::cap::ObjKind::Zombie(_));
            if !embedded {
                crate::syscall::finalise_cap(removed);
            } else if is_final {
                crate::syscall::finalise_cap_value(removed, Some(child), tid);
            }
            n += 1;
        }
    }
    let _ = cleared;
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

/// Remove every TCB embedded slot cap that references object `id` (seL4 MDB
/// revoke also removes TCB-held caps; returns number cleared).
pub fn revoke_object_in_tcb_slots(id: u64) -> usize {
    let mut n = 0usize;
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if !e.live || e.ty != ObjType::Tcb { continue; }
            for s in 0..crate::cap::TCB_CNODE_SLOTS {
                let c = tcb_slot_by_base(e.frame, s);
                if !c.is_null() && crate::cap::cap_obj_id(&c) == id {
                    tcb_set_slot_by_base(e.frame, s, crate::cap::EMPTY_CAP);
                    n += 1;
                }
            }
        }
    }
    n
}

/// True if any live capability anywhere still references an object of `kind`.
pub fn any_cap_to(kind: crate::cap::ObjKind) -> bool {
    let oid = crate::cap::obj_id_of(kind);
    if oid == 0 { return false; }
    let matches = |c: &crate::cap::Cap| !c.is_null() && crate::cap::cap_obj_id(c) == oid;
    for t in 0..crate::sched::task_count() {
        let caps = crate::sched::task_caps(t);
        let cap = caps.capacity();
        for s in 0..cap { if let Some(c) = caps.get(s) { if matches(&c) { return true; } } }
        // Task root/buffer/fault/timeout caps are derived capability instances
        // held by the thread outside its CapTable (seL4 TCB embedded slots).
        for c in [crate::sched::task_root_cap(t), crate::sched::task_ipcbuf_cap(t), crate::sched::task_fault_cap(t), crate::sched::task_timeout_cap(t)] {
            if matches(&c) { return true; }
        }
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live { continue; }
            // TCB embedded caps (IPC buffer, cRoot, vRoot, fault/timeout
            // handler) also hold a capability to their object (D3).
            if e.ty == ObjType::Tcb {
                for s in 0..crate::cap::TCB_CNODE_SLOTS { if matches(&tcb_slot_by_base(e.frame, s)) { return true; } }
                continue;
            }
            if e.ty != ObjType::CNode || e.cnode.capacity() == 0 { continue; }
            let caps = &e.cnode;
            let cap = caps.capacity();
            for s in 0..cap { if let Some(c) = caps.get(s) { if matches(&c) { return true; } } }
        }
    }
    false
}

/// Number of live capability instances referencing the object kind `kind`
/// (task CapTables, standalone CNode tables and TCB embedded slots).
pub fn count_caps_to(kind: crate::cap::ObjKind) -> usize {
    let oid = crate::cap::obj_id_of(kind);
    if oid == 0 { return 0; }
    let matches = |c: &crate::cap::Cap| !c.is_null() && crate::cap::cap_obj_id(c) == oid;
    let mut n = 0usize;
    for t in 0..crate::sched::task_count() {
        let caps = crate::sched::task_caps(t);
        for s in 0..caps.capacity() { if let Some(c) = caps.get(s) { if matches(&c) { n += 1; } } }
        for c in [crate::sched::task_root_cap(t), crate::sched::task_ipcbuf_cap(t), crate::sched::task_fault_cap(t), crate::sched::task_timeout_cap(t)] {
            if matches(&c) { n += 1; }
        }
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live { continue; }
            if e.ty == ObjType::Tcb {
                for s in 0..crate::cap::TCB_CNODE_SLOTS { if matches(&tcb_slot_by_base(e.frame, s)) { n += 1; } }
                continue;
            }
            if e.ty != ObjType::CNode || e.cnode.capacity() == 0 { continue; }
            let caps = &e.cnode;
            for s in 0..caps.capacity() { if let Some(c) = caps.get(s) { if matches(&c) { n += 1; } } }
        }
    }
    n
}

/// seL4 `slotCapLongRunningDelete`: a capability whose final reference is a
/// TCB or CNode (or a zombie) is still being deleted and cannot be installed
/// as a thread's CSpace/VSpace root.
pub fn slot_cap_long_running_delete(cap: &crate::cap::Cap) -> bool {
    match cap.kind() {
        crate::cap::ObjKind::Zombie(_) => true,
        crate::cap::ObjKind::Tcb(_) | crate::cap::ObjKind::CNode(_) => count_caps_to(cap.kind()) <= 1,
        _ => false,
    }
}

#[cfg(target_arch = "x86_64")]
fn ept_pml4_pa_for_destroy(parent_id: u64) -> Option<u64> {
    match idx(parent_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::EptPml4 => {
            let f = (*objs())[i].frame;
            if f != 0 { Some(f) } else { None }
        }
        _ => None,
    }
}

/// Destroy an object: mark it dead, free its backing frames and revoke every
/// capability referencing it. Returns the number of capabilities revoked.
pub fn destroy(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    let i = match idx(id) { Some(i) => i, None => return 0 };
    let (frame, ty, region_len, from_untyped, vspace_root, _dead_refs, dead_fsize, is_dev) = {
        if !(*objs())[i].live { return 0; }
        let dr = (*objs())[i].fr.refs;
        let dfs = (*objs())[i].fr.size;
        let is_dev = (*objs())[i].fr.device;
        // seL4 deleteASID: return the VSpace's ASID to its pool while the
        // object entry is still live (before free_obj_slot).
        if (*objs())[i].ty == ObjType::VSpace {
            crate::object::vspace_free_asid(id);
        }
        let mut f = (*objs())[i].frame;
        let t = (*objs())[i].ty;
        let rl = (*objs())[i].mmio_len;
        let fu = (*objs())[i].from_untyped;
        let vr = if (*objs())[i].ty == ObjType::VSpace { (*objs())[i].mmio_base } else { 0 };
        if t == ObjType::CNode {
            // The slots live in the CNode's untyped memory (not owned heap).
            let owned = (*objs())[i].cnode.owned;
            if owned { (*objs())[i].cnode = crate::cap::CapTable::new(); }
            else { (*objs())[i].cnode = crate::cap::CapTable::new(); }
        }
        if t == ObjType::SchedContext {
            let bound = sc_state_mut(&mut (*objs())[i]).tcb;
            if bound > 0 && (bound as usize) < crate::sched::task_count() {
                crate::sched::unbind_sc_from_task(bound as usize);
            }
            crate::object::sc_unbind_ntfn(id);
            // seL4 schedContext_unbindReply: drop any reply object carrying
            // this SC and complete a pending yield-to.
            crate::object::sc_unbind_replies(id);
            crate::object::sc_complete_yield_to(id);
            // TCBs referencing it via tcb_sc must be unbound too.
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb
                    && tcb_sc(crate::object::obj_id_at(k)) == id {
                    tcb_set_sc(crate::object::obj_id_at(k), 0);
                }
            }
        }
        if t == ObjType::Tcb {
            let bound = tcb_bound_tid(id);
            if bound > 0 && (bound as usize) < crate::sched::task_count() {
                let tid = bound as usize;
                let _ = crate::sched::kill_task(tid);
            }
        }
        if t == ObjType::IosSpace {
            let root = (*objs())[i].frame;
            if root != 0 { crate::vmm::iommu_destroy(root); }
            // seL4 finaliseCap(IOSpace): iommu_destroy already released the root
            // (and lower tables) exactly once; do not free it again below.
            f = 0;
        }
        if t == ObjType::IoPageTable {
            // seL4 deleteIOPageTable: detach the table from its IOSpace mapping
            // and clear the page. The page is the object's untyped memory.
            let ios_id = iopt_ios(id);
            if ios_id != 0 {
                if let Some((mapped, rid, ioaddr, level)) = iopt_state(id) {
                    if mapped {
                        if let Some(root) = iospace_root(ios_id) {
                            if level == 0 {
                                let _ = crate::vmm::iommu_clear_context_root(root, rid, (*objs())[i].frame);
                            } else if let Some((_, asr, _)) = crate::vmm::iommu_context(root, rid) {
                                let _ = crate::vmm::iommu_clear_iopt_leaf(asr, ioaddr, (*objs())[i].frame);
                            }
                        }
                    }
                }
            }
            let page = (*objs())[i].frame;
            if page != 0 { unsafe { core::ptr::write_bytes(page as *mut u8, 0, 4096) }; }
        }
        if t == ObjType::EptPml4 {
            let root = (*objs())[i].frame;
            // Free lower EPT tables allocated by the kernel, but not the PML4
            // page itself: it is the EPT PML4 object's own untyped memory.
            if root != 0 { crate::vmm::ept_destroy_children(root); (*objs())[i].frame = 0; }
            // seL4 finaliseCap(EPT PML4): clear the EPTP reference from every
            // VCPU/TCB that pointed at this EPT root before freeing it (A67/B11).
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb
                    && tcb_vcpu_ept(crate::object::obj_id_at(k)) == id {
                    tcb_set_vcpu_ept(crate::object::obj_id_at(k), 0);
                }
            }
            // Also drop any VCPU whose EPTP was programmed to this root page.
            #[cfg(target_arch = "x86_64")]
            if root != 0 {
                for k in 0..objs().len() {
                    if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Vcpu {
                        let h = (*objs())[k].mmio_base;
                        if h != 0 && crate::vmm::get_eptp(h) == Some(root) {
                            crate::vmm::clear_eptp(h);
                        }
                    }
                }
            }
        }
        if t == ObjType::EptPdpt || t == ObjType::EptPd || t == ObjType::EptPt {
            // seL4 finaliseCap: unmapEPTPageTable detaches the table from its
            // parent EPT and clears its memory before the page is freed.
            #[cfg(target_arch = "x86_64")]
            let (parent, gpa) = ((*objs())[i].tbl.ept_parent, (*objs())[i].tbl.ept_gpa);
            let root = (*objs())[i].frame;
            #[cfg(target_arch = "x86_64")]
            if parent != 0 && root != 0 {
                let level = match t { ObjType::EptPdpt => 1u32, ObjType::EptPd => 2, _ => 3 };
                if let Some(pml4_pa) = ept_pml4_pa_for_destroy(parent) {
                    let _ = crate::arch::x86_64::ept::detach_table(pml4_pa, level, gpa, root);
                }
            }
            if root != 0 {
                unsafe { core::ptr::write_bytes(root as *mut u8, 0, 4096) };
                (*objs())[i].frame = 0;
            }
        }
        if t == ObjType::Vcpu {
            let h = (*objs())[i].mmio_base;
            let _ = crate::vmm::destroy(h);
            // Unlink from any TCB/task still referencing this VCPU: clear the
            // TCB's tcb_vcpu and the bound task's vcpu_obj so no stale/ABA
            // reference survives object-id reuse (A67/B28).
            let mut bound_tids: [usize; 8] = [0; 8];
            let mut nb = 0usize;
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb {
                    let mut matched = false;
                    let tid_k = crate::object::obj_id_at(k);
                    if tcb_vcpu(tid_k) == Some(id) {
                        tcb_set_vcpu(tid_k, 0);
                        matched = true;
                    }
                    // tcb_ept irrelevant here; find the task bound to this TCB.
                    let tk_tid = tcb_bound_tid(crate::object::obj_id_at(k));
                    if tk_tid > 0 && matched {
                        let t = tk_tid as usize;
                        if nb < bound_tids.len() { bound_tids[nb] = t; nb += 1; }
                    }
                }
            }
            for bi in 0..nb {
                let t = bound_tids[bi];
                if t < crate::sched::task_count() {
                    let tk = crate::sched::task_mut(t);
                    if tk.vcpu_obj == id { tk.vcpu_obj = 0; }
                }
            }
            // Fallback: scan tasks whose vcpu_obj still names this VCPU.
            for t in 1..crate::sched::task_count() {
                let tk = crate::sched::task_mut(t);
                if tk.vcpu_obj == id { tk.vcpu_obj = 0; }
            }
        }
        if t == ObjType::IoPort {
            // seL4 Arch_finaliseCap(io_port) + Arch_postCapDeletion: remove any
            // guest passthrough for this port range (set the trap bits again on
            // every VCPU that may have enabled it) and return the range to the
            // global allocation bitmap.
            let (first, last) = ((*objs())[i].asid.base, (*objs())[i].asid.used);
            #[cfg(target_arch = "x86_64")]
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Vcpu {
                    let h = (*objs())[k].mmio_base;
                    if h != 0 { let _ = crate::vmm::set_io_bitmap(h, first as u16, last as u16, true); }
                }
            }
            crate::object::ioport_set_range(first, last, false);
        }
        if t == ObjType::IrqHandler {
            let irq = (*objs())[i].irq_h.irq;
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Notification
                    && (*objs())[k].irq_h.irq == irq
                {
                    (*objs())[k].irq_h.irq = 255;
                }
            }
            // seL4 deletedIRQHandler: the IRQ returns to Inactive once the
            // handler object is finalised; irq_is_active is derived from live
            // IrqHandler objects, so nothing else to clear here.
            let _ = irq;
        }
        if t == ObjType::Notification {
            // seL4 finaliseCap(notification) -> schedContextMaybeUnbindNtfn.
            let sc = ntfn_state_mut(&mut (*objs())[i]).sc;
            if sc != 0 { crate::object::sc_unbind_ntfn(sc); }
            crate::sched::abort_notification_waiters(id);
            // seL4 unbindMaybeNotification: clear every TCB's bound notification
            // reference and the task mirror before the object id is reused.
            for k in 0..objs().len() {
                let tid_k = crate::object::obj_id_at(k);
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb
                    && tcb_bound_ntfn(tid_k) == id {
                    tcb_set_bound_ntfn(tid_k, 0);
                    let tid = tcb_bound_tid(tid_k);
                    if tid > 0 && (tid as usize) < crate::sched::task_count() {
                        let tk = crate::sched::task_mut(tid as usize);
                        if tk.bound_ntfn == id { tk.bound_ntfn = 0; }
                    }
                }
            }
            for tid in 1..crate::sched::task_count() {
                let tk = crate::sched::task_mut(tid);
                if tk.bound_ntfn == id { tk.bound_ntfn = 0; }
            }
        }
        if t == ObjType::Endpoint {
            // Wait queues are embedded in the object entry itself.
            crate::sched::abort_endpoint_waiters(ep_queue_mut(&mut (*objs())[i]));
        }
        if t == ObjType::Reply {
            let target = reply_state_mut(&mut (*objs())[i]).to();
            if target >= 0 && (target as usize) < crate::sched::task_count() {
                crate::sched::cancel_reply_target(target as usize, id);
            }
        }
        if t != ObjType::PageTable { free_obj_slot(i); }
        if t != ObjType::PageTable {
            (*objs())[i].frame = 0;
            (*objs())[i].fr.size = 0;
        }
        (f, t, rl, fu, vr, dr, dfs, is_dev)
    };
    // seL4 finaliseCap: a TCB embedded slot holding a cap to the object being
    // destroyed must not keep a dangling reference. Clear matching embedded
    // caps before revoking user-space capabilities.
    let dead_kind = crate::cap::obj_id_of_match(id);
    unsafe {
        for k in 0..objs().len() {
            if k == i || !(*objs())[k].live || (*objs())[k].ty != ObjType::Tcb { continue; }
            for s in 0..crate::cap::TCB_CNODE_SLOTS {
                let c = tcb_slot_by_base((*objs())[k].frame, s);
                if !c.is_null() && dead_kind(c) {
                    tcb_set_slot_by_base((*objs())[k].frame, s, crate::cap::EMPTY_CAP);
                }
            }
        }
    }
    untyped_remove_child(id);
    if ty == ObjType::PageTable {
        // seL4 Arch_finaliseCap(page_table): if mapped, unmap it from its parent
        // VSpace (final cap only, guarded by the cap derivation check in the
        // invocation paths), then clear the table page. The page is either the
        // object's untyped memory (explicit PageTable) or borrowed from a VSpace
        // (so free_user_space frees it), never an independent PMM allocation.
        if let Some((vs_id, va)) = pagetable_mapped(id) {
            let level = pagetable_level(id).unwrap_or(3);
            let _ = vspace_detach_table(vs_id, level, va, frame);
            if frame != 0 { unsafe { core::ptr::write_bytes(frame as *mut u8, 0, 4096) }; }
        }
        if frame != 0 && from_untyped {
            clear_untyped_bits_for(frame, 1);
        }
        if frame != 0 && !from_untyped && !pagetable_borrowed(id) {
            // Kernel-created PageTable outside an untyped (boot setup): release
            // the PMM metadata frame.
            pmm::free_meta_or_frame(frame);
        }
        (*objs())[i].frame = 0;
        (*objs())[i].fr.size = 0;
        free_obj_slot(i);
        return crate::sched::revoke_object_everywhere(id);
    }
    if vspace_root != 0 {
        // Flush/stall remote cores still running this address space BEFORE
        // releasing its page-table frames (A68/B12).
        crate::sched::stall_and_shootdown_vspace(vspace_root);
        crate::sched::detach_vspace(vspace_root);
        crate::arch::free_user_space(vspace_root);
        forget_vspace(vspace_root);
    }
    let n = crate::sched::revoke_object_everywhere(id);
    // Device (MMIO) frames/untypeds are platform memory: unmap, never free to PMM.
    if is_dev {
        if frame != 0 {
            let pages = core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE);
            if ty == ObjType::Untyped {
                let pages = (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
                for p in 0..pages { crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64); }
            } else {
                for p in 0..pages { crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64); }
            }
        }
        return n;
    }
    if frame != 0 && from_untyped {
        // Object carved from an untyped: `frame` is its base address inside the
        // untyped (or its own backing frame for Frame/PageTable/VSpace). Only
        // those arch objects own a PMM-independent frame that must be unmapped;
        // side-table objects (Endpoint/Notification/...) merely release their
        // untyped bits.
        let owns_frame = matches!(ty, ObjType::Frame | ObjType::VSpace
            | ObjType::Tcb | ObjType::SchedContext);
        let pages = match ty {
            ObjType::Frame => core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE),
            ObjType::Tcb => 1,
            ObjType::SchedContext => 1,
            ObjType::Vcpu => core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE),
            ObjType::EptPml4 | ObjType::EptPdpt | ObjType::EptPd | ObjType::EptPt
            | ObjType::IoPageTable => 1,
            ObjType::Endpoint | ObjType::Notification | ObjType::Reply | ObjType::CNode
            | ObjType::IrqHandler => ((region_len as usize).max(1) + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
            _ => (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
        };
        if owns_frame {
            for p in 0..pages {
                crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
            }
        }
        if pages > 0 { clear_untyped_bits_for(frame, pages); }
    } else if frame != 0 {
        match ty {
            ObjType::Untyped => {
                let pages = (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
                for p in 0..pages {
                    let f = frame + (p * pmm::FRAME_SIZE) as u64;
                    crate::sched::unmap_frame_everywhere(f);
                    pmm::free_frame(f);
                }
            }
            ObjType::SchedContext => {
                // Kernel-created SC (boot init SC) owns a metadata-pool page;
                // it was never mapped into a user VSpace.
                pmm::free_meta_or_frame(frame);
            }
            ObjType::Frame => {
                // Frames created by the kernel outside any untyped (boot payload
                // module frames) are not PMM-owned; never free them here.
                if !from_untyped { return n; }
                // seL4 Arch_finaliseCap(frame): on final cap deletion the frame
                // is unmapped from every VSpace/EPT/IOMMU immediately, so no
                // dangling mapping can outlive its last capability. After the
                // scan the mapping reference count is zero and the page is
                // returned to the PMM (no deferred free).
                let fsz = if dead_fsize == 0 { FRAME_SIZE_SMALL } else { dead_fsize };
                let pages = (fsz / pmm::FRAME_SIZE as u64) as usize;
                for p in 0..pages {
                    crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
                }
                if let Some(i) = idx(id) {
                    (*objs())[i].fr.refs = 0;
                }
                for p in 0..pages {
                    pmm::free_frame(frame + (p * pmm::FRAME_SIZE) as u64);
                }
            }
            _ => {
                crate::sched::unmap_frame_everywhere(frame);
                pmm::free_frame(frame);
            }
        }
    }
    n
}
