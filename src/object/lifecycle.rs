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
    // seL4 cteRevoke has no iteration cap: each iteration unlinks one MDB
    // child, so the list strictly shrinks and the loop terminates when the
    // next entry is no longer a child.
    loop {
        let root_tid = if root.cnode_id == 0 { tid } else { 0 };
        let next_tok = match crate::cspace::cnode_table_ref(root_tid, root.cnode_id) {
            Some(t) => t.mdb(root.index).next(),
            None => break,
        };
        if next_tok == 0 { break; }
        let child = cte_to_slot(next_tok);
        let child_tid = if child.cnode_id == 0 { tid } else { 0 };
        let ccap = child.cap(child_tid);
        if ccap.is_null() { break; }
        if !crate::cspace::slot_is_mdb_parent_of(tid, root, child) { break; }
        // seL4 cteDelete(child, true): finalise the descendant capability
        // (while it is still MDB-linked), then unlink it from the MDB.
        let is_final = crate::cspace::is_final_capability(child_tid, child);
        let removed = empty_slot(child_tid, child);
        if !removed.is_null() {
            cleared.push(child);
            let embedded = matches!(removed.kind(), crate::cap::ObjKind::Tcb(_) | crate::cap::ObjKind::CNode(_) | crate::cap::ObjKind::Zombie(_));
            if !embedded {
                crate::syscall::finalise_cap(removed, Some(is_final));
            } else if is_final {
                crate::syscall::finalise_cap_value(removed, Some(true), child_tid);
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
        for i in crate::object::live_entry_addrs() {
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
        for i in crate::object::live_entry_addrs() {
            let e = &(*objs())[i];
            if !e.live { continue; }
            // TCB embedded caps (IPC buffer, cRoot, vRoot, fault/timeout
            // handler) also hold a capability to their object (D3).
            if e.ty == ObjType::Tcb {
                for s in 0..crate::cap::TCB_CNODE_SLOTS { if matches(&tcb_slot_by_base(e.frame, s)) { return true; } }
                continue;
            }
        }
    }
    let mut found = false;
    crate::object::cnode_for_each(|caps| {
        for s in 0..caps.capacity() {
            if let Some(c) = caps.get(s) { if matches(&c) { found = true; } }
        }
    });
    found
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
        for i in crate::object::live_entry_addrs() {
            let e = &(*objs())[i];
            if !e.live { continue; }
            if e.ty == ObjType::Tcb {
                for s in 0..crate::cap::TCB_CNODE_SLOTS { if matches(&tcb_slot_by_base(e.frame, s)) { n += 1; } }
                continue;
            }
        }
    }
    crate::object::cnode_for_each(|caps| {
        for s in 0..caps.capacity() { if let Some(c) = caps.get(s) { if matches(&c) { n += 1; } } }
    });
    n
}

/// True if any TCB embedded CNode slot or task mirror cap still references
/// object `id`. Those slots are written directly by the kernel (TCB_Configure,
/// TCB_SetSpace, TCB_SetIPCBuffer, ...) and are not part of the global MDB
/// list, so `isFinalCapability` cannot see them. Used by the leaf-object fast
/// path in `finalise_cap` before destroying an object without the full
/// `any_cap_to` sweep.
pub fn tcb_embedded_refs(id: u64) -> bool {
    let matches = |c: &crate::cap::Cap| !c.is_null() && crate::cap::cap_obj_id(c) == id;
    for t in 0..crate::sched::task_count() {
        for c in [crate::sched::task_root_cap(t), crate::sched::task_ipcbuf_cap(t),
                  crate::sched::task_fault_cap(t), crate::sched::task_timeout_cap(t)] {
            if matches(&c) { return true; }
        }
        // Tasks without a CNode root keep their caps in the inline Task table
        // (not MDB-linked): scan it too.
        if crate::sched::task(t).cspace == 0 {
            let caps = crate::sched::task_caps(t);
            for s in 0..caps.capacity() {
                if let Some(c) = caps.get(s) { if matches(&c) { return true; } }
            }
        }
    }
    unsafe {
        for i in crate::object::live_entry_addrs() {
            let e = &(*objs())[i];
            if !e.live || e.ty != ObjType::Tcb { continue; }
            for s in 0..crate::cap::TCB_CNODE_SLOTS {
                if matches(&tcb_slot_by_base(e.frame, s)) { return true; }
            }
        }
    }
    false
}

/// seL4 `finaliseCap` for a leaf object (Frame / PageTable) whose capability
/// being deleted is the final reference: `isFinalCapability` said no MDB
/// neighbour refers to the same object and no TCB embedded slot holds one.
/// Tear the object down without the O(total caps) `revoke_object_everywhere`
/// sweep: seL4 has no such sweep (the MDB owns revocation), easyos keeps it
/// only as a defence-in-depth pass for the generic `destroy` path.
pub fn destroy_leaf_final(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    if let Some((size, device, freeable)) = crate::object::frame_unregister(id) {
        let pages = core::cmp::max(1, (size / pmm::FRAME_SIZE as u64) as usize);
        if freeable && !device {
            for p in 0..pages {
                pmm::free_frame(id + (p * pmm::FRAME_SIZE) as u64);
            }
        }
        return 0;
    }
    if let Some((_level, borrowed, freeable)) = crate::object::pagetable_unregister(id) {
        if !borrowed && freeable { pmm::free_meta_or_frame(id); }
        return 0;
    }
    // Non-leaf kinds keep the full teardown path.
    drop(_bkl);
    destroy(id)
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

/// Destroy an object: mark it dead, free its backing frames and revoke every
/// capability referencing it. Returns the number of capabilities revoked.
pub fn destroy(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    // Frame objects have no Entry-pool record: their id is the physical page
    // base and their size/device flag live in the kernel-global Frame table.
    if crate::object::irq_clear_handler(id) {
        // seL4 deletedIRQHandler: the IRQ line becomes free.
        return crate::sched::revoke_object_everywhere(id);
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
        return crate::sched::revoke_object_everywhere(id);
    }
    if crate::object::iospace_unregister(id) {
        crate::vmm::iommu_destroy(id);
        return crate::sched::revoke_object_everywhere(id);
    }
    if crate::object::iopt_unregister(id) {
        unsafe { core::ptr::write_bytes(id as *mut u8, 0, 4096) };
        return crate::sched::revoke_object_everywhere(id);
    }
    if let Some(kind) = crate::object::ept_unregister(id) {
        if kind == crate::object::EptKind::Pml4 {
            // seL4 finaliseCap(ept_pml4_cap): deleteEPTASID frees the ASID
            // slot assigned via ASIDPoolAssign.
            let ept_asid = crate::object::vspace::root_meta_get(id, crate::object::vspace::VS_META_ASID);
            if ept_asid != 0 {
                crate::object::asid_pool_free(ept_asid);
                crate::object::vspace::root_meta_set(id, crate::object::vspace::VS_META_ASID, 0);
            }
            crate::vmm::ept_destroy_children(id);
            // seL4 finaliseCap(EPT PML4): clear EPTP references on TCBs/VCPUs.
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
                    if h != 0 && crate::vmm::get_eptp(h) == Some(id) { crate::vmm::clear_eptp(h); }
                }
            }
        } else {
            unsafe { core::ptr::write_bytes(id as *mut u8, 0, 4096) };
        }
        return crate::sched::revoke_object_everywhere(id);
    }
    if crate::object::cnode_remove(id) {
        // CNode object id is its CTE array base; removing the table drops the
        // descriptor (and frees the CTE frames for kernel-created CNodes).
        return crate::sched::revoke_object_everywhere(id);
    }
    if crate::object::endpoint_unregister(id) {
        crate::sched::abort_endpoint_waiters(ep_queue_at(id));
        return crate::sched::revoke_object_everywhere(id);
    }
    if crate::object::reply_unregister(id) {
        let target = reply_state_at(id).to();
        if target >= 0 && (target as usize) < crate::sched::task_count() {
            crate::sched::cancel_reply_target(target as usize, id);
        }
        return crate::sched::revoke_object_everywhere(id);
    }
    if let Some(freeable) = crate::object::asid_pool_unregister_obj(id) {
        // seL4 deleteASIDPool: clear the ASID table slot and free kernel pages.
        crate::object::asid_pool_clear_slot(id);
        if freeable { pmm::free_meta_or_frame(id); }
        return crate::sched::revoke_object_everywhere(id);
    }
    if let Some((_level, borrowed, freeable)) = crate::object::pagetable_unregister(id) {
        if !borrowed && freeable { pmm::free_meta_or_frame(id); }
        return crate::sched::revoke_object_everywhere(id);
    }
    if let Some((size, device, freeable)) = crate::object::frame_unregister(id) {
        let pages = core::cmp::max(1, (size / pmm::FRAME_SIZE as u64) as usize);
        // The mapping (if any) was unmapped by finalise_mapping from the
        // capability's own mapped ASID/address/type fields (seL4
        // Arch_finaliseCap(frame)); do not sweep other VSpaces here.
        if freeable && !device {
            for p in 0..pages {
                pmm::free_frame(id + (p * pmm::FRAME_SIZE) as u64);
            }
        }
        return crate::sched::revoke_object_everywhere(id);
    }
    let i = match idx(id) { Some(i) => i, None => return 0 };
    let (frame, ty, region_len, from_untyped, vspace_root, _dead_refs, dead_fsize, is_dev) = {
        if !(*objs())[i].live { return 0; }
        let dr = 0u32;
        let dfs = (*objs())[i].mmio_len;
        let is_dev = (*objs())[i].device;
        // seL4 deleteASID: return the VSpace's ASID to its pool while the
        // object entry is still live (before free_obj_slot).
        if (*objs())[i].ty == ObjType::VSpace {
            crate::object::vspace_free_asid(id);
        }
        let f = (*objs())[i].frame;
        let t = (*objs())[i].ty;
        let rl = (*objs())[i].mmio_len;
        let fu = entry_from_untyped(&(*objs())[i]);
        let vr = if (*objs())[i].ty == ObjType::VSpace { (*objs())[i].frame } else { 0 };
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
            for k in crate::object::live_entry_addrs() {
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
                // The scheduler slot pointed into this TCB object's memory;
                // detach it before the object memory is released.
                crate::sched::detach_task_slot(tid);
            }
        }
        if t == ObjType::Vcpu {
            let h = (*objs())[i].frame;
            let _ = crate::vmm::destroy(h);
            // Unlink from any TCB/task still referencing this VCPU: clear the
            // TCB's tcb_vcpu and the bound task's vcpu_obj so no stale/ABA
            // reference survives object-id reuse (A67/B28).
            let mut bound_tids: [usize; 8] = [0; 8];
            let mut nb = 0usize;
            for k in crate::object::live_entry_addrs() {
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
        if t == ObjType::Notification {
            // seL4 finaliseCap(notification) -> schedContextMaybeUnbindNtfn and
            // the IRQ handler's notification slot reference is dropped
            // (deleting the notification cap unbinds the IRQ binding).
            let sc = ntfn_state_mut(&mut (*objs())[i]).sc;
            if sc != 0 { crate::object::sc_unbind_ntfn(sc); }
            crate::object::unbind_notification_irq(id);
            crate::sched::abort_notification_waiters(id);
            // seL4 unbindMaybeNotification: clear every TCB's bound notification
            // reference and the task mirror before the object id is reused.
            for k in crate::object::live_entry_addrs() {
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
        free_obj_slot(i);
        (*objs())[i].frame = 0;
        (f, t, rl, fu, vr, dr, dfs, is_dev)
    };
    // seL4 finaliseCap: a TCB embedded slot holding a cap to the object being
    // destroyed must not keep a dangling reference. Clear matching embedded
    // caps before revoking user-space capabilities.
    let dead_kind = crate::cap::obj_id_of_match(id);
    unsafe {
        for k in crate::object::live_entry_addrs() {
            if k == i || !(*objs())[k].live || (*objs())[k].ty != ObjType::Tcb { continue; }
            for s in 0..crate::cap::TCB_CNODE_SLOTS {
                let c = tcb_slot_by_base((*objs())[k].frame, s);
                if !c.is_null() && dead_kind(c) {
                    tcb_set_slot_by_base((*objs())[k].frame, s, crate::cap::EMPTY_CAP);
                }
            }
        }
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
    // Device (MMIO) frames/untypeds are platform memory: never freed to the
    // PMM. seL4 finaliseCap(untyped/frame) does not sweep other address
    // spaces by physical address: a device Frame's own mapping is removed by
    // finalise_mapping(cap) from the capability's mapping fields, and other
    // still-live caps/mappings of the same MMIO window must be left intact
    // (A51).
    if is_dev {
        let _ = (frame, dead_fsize, region_len);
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
