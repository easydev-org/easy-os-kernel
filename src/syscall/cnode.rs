//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;
use super::vspace::{mapped_vs_id, cap_has_children};


// ---------------------------------------------------------------------------
// CNode
// ---------------------------------------------------------------------------

pub(super) fn decode_cnode_invocation(a: &Args, cap: Cap, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    if label < INV_CNODEREVOKE || label > INV_CNODEROTATE {
        return Err(SE_ILLEGAL_OPERATION);
    }
    if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
    let index = get_arg(tid, 0);
    let depth = get_arg(tid, 1);
    let dest_slot = cspace::lookup_target_slot(tid, cap, index, depth)?;
    match label {
        INV_CNODEREVOKE => {
            let c = dest_slot.cap(tid);
            // seL4 cteRevoke on an untyped cap: reclaim every child object
            // carved from this untyped and reset its free index so the whole
            // region can be retyped again (cteRevoke on an untyped finalises
            // the descendants via resetUntypedCap).
            if let ObjKind::Untyped(_) = c.kind() {
                // seL4 cteRevoke on an untyped cap: cteRevoke walks the MDB
                // derivation subtree and deletes every descendant capability
                // (finalising objects whose last cap is removed). The free
                // index is reset lazily on the next Retype (resetUntypedCap
                // when the cap has no children).
                let _ = object::revoke_cap_subtree(tid, dest_slot);
            } else {
                // seL4 cteRevoke -> cteDelete -> finaliseSlot: after clearing
                // the derivation subtree, any object whose last capability was
                // removed is finalised immediately (frames freed, waiters
                // cancelled, TCBs prepared).
                let _ = object::revoke_and_finalise(tid, dest_slot);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_CNODEDELETE => {
            delete_slot(tid, dest_slot);
            let st = sched::task_ref(tid).state;
            if st != sched::ST_DEAD && st != sched::ST_INACTIVE {
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
            }
            Ok(())
        }
        INV_CNODECANCELBADGEDSENDS => {
            let c = dest_slot.cap(tid);
            // seL4 hasCancelSendRights: Endpoint cap with Send+Receive+Grant+
            // GrantReply rights; anything else is IllegalOperation.
            if let ObjKind::Endpoint(ep_id) = c.kind() {
                if !(c.can_send() && c.can_receive() && c.can_grant() && c.can_grant_reply()) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if c.badge() != 0 { sched::cancel_badged_sends(ep_id, c.badge()); }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            } else {
                Err(SE_ILLEGAL_OPERATION)
            }
        }
        INV_CNODECOPY | INV_CNODEMINT | INV_CNODEMOVE | INV_CNODEMUTATE => {
            if length < 4 || a.extra_caps_n() == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let src_index = get_arg(tid, 2);
            let src_depth = get_arg(tid, 3);
            let src_root = a.extra_cap(tid, 0);
            if !dest_slot.is_empty(tid) { return Err(SE_DELETE_FIRST); }
            let src_slot = cspace::lookup_source_slot(tid, src_root, src_index, src_depth)?;
            let src_cap = src_slot.cap(tid);
            if src_cap.is_null() {
                error::set_failed_lookup(true, error::LookupFault::missing_capability(src_depth));
                return Err(SE_FAILED_LOOKUP);
            }
            let new_cap;
            let mut is_move = false;
            match label {
                INV_CNODECOPY => {
                    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
                    let rights = Rights::from_word(get_arg(tid, 4));
                    let masked = cspace::mask_cap_rights(rights, src_cap);
                    // seL4 deriveCap: a zombie source yields a null cap ->
                    // IllegalOperation.
                    if matches!(masked.kind(), ObjKind::Zombie(_)) { return Err(SE_ILLEGAL_OPERATION); }
                    new_cap = match cspace::derive_cap_checked(masked, tid, src_slot) {
                        Some(c) => c,
                        None => {
                            if matches!(src_cap.kind(), ObjKind::Untyped(_)) {
                                error::set_revoke_first(0);
                                return Err(SE_REVOKE_FIRST);
                            }
                            return Err(SE_ILLEGAL_OPERATION);
                        }
                    };
                }
                INV_CNODEMINT => {
                    if length < 6 { return Err(SE_TRUNCATED_MESSAGE); }
                    let rights = Rights::from_word(get_arg(tid, 4));
                    let badge = get_arg(tid, 5);
                    let masked = cspace::mask_cap_rights(rights, src_cap);
                    let updated = cspace::update_cap_data(false, badge, masked);
                    if updated.is_null() { return Err(SE_ILLEGAL_OPERATION); }
                    new_cap = match cspace::derive_cap_checked(updated, tid, src_slot) {
                        Some(c) => c,
                        None => {
                            if matches!(src_cap.kind(), ObjKind::Untyped(_)) {
                                error::set_revoke_first(0);
                                return Err(SE_REVOKE_FIRST);
                            }
                            return Err(SE_ILLEGAL_OPERATION);
                        }
                    };
                }
                INV_CNODEMOVE => { new_cap = src_cap; is_move = true; }
                INV_CNODEMUTATE => {
                    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
                    let badge = get_arg(tid, 4);
                    new_cap = cspace::update_cap_data(true, badge, src_cap);
                    is_move = true;
                }
                _ => unreachable!(),
            }
            if new_cap.is_null() { return Err(SE_ILLEGAL_OPERATION); }
            if is_move {
                cspace::cte_move(tid, new_cap, src_slot, dest_slot);
            } else {
                cspace::cte_insert(tid, new_cap, src_slot, dest_slot);
                // seL4 cteInsert -> setUntypedCapAsFull: copying/minting an
                // untyped cap of the same region and block size marks the
                // source cap full so the parent cannot be retyped over it.
                if src_cap.is_untyped() && new_cap.is_untyped()
                    && src_cap.untyped_ptr() == new_cap.untyped_ptr()
                    && src_cap.untyped_block_size() == new_cap.untyped_block_size()
                {
                    let sc = src_slot.cap(tid);
                    if sc.is_untyped() {
                        let full = 1u64 << (sc.untyped_block_size() as u32);
                        cspace::cte_set_cap(tid, src_slot, sc.set_free_index(full));
                    }
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_CNODEROTATE => {
            if length < 8 || a.extra_caps_n() < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let pivot_badge = get_arg(tid, 2);
            let pivot_index = get_arg(tid, 3);
            let pivot_depth = get_arg(tid, 4);
            let src_badge = get_arg(tid, 5);
            let src_index = get_arg(tid, 6);
            let src_depth = get_arg(tid, 7);
            let pivot_root = a.extra_cap(tid, 0);
            let src_root = a.extra_cap(tid, 1);
            let src_slot = cspace::lookup_source_slot(tid, src_root, src_index, src_depth)?;
            let pivot_slot = cspace::lookup_source_slot(tid, pivot_root, pivot_index, pivot_depth)?;
            if pivot_slot.index == src_slot.index && pivot_slot.cnode_id == src_slot.cnode_id { return Err(SE_ILLEGAL_OPERATION); }
            if dest_slot.index == pivot_slot.index && dest_slot.cnode_id == pivot_slot.cnode_id { return Err(SE_ILLEGAL_OPERATION); }
            if !(dest_slot.index == src_slot.index && dest_slot.cnode_id == src_slot.cnode_id) {
                if !dest_slot.is_empty(tid) { return Err(SE_DELETE_FIRST); }
            }
            let src_cap = src_slot.cap(tid);
            let pivot_cap = pivot_slot.cap(tid);
            if src_cap.is_null() { error::set_failed_lookup(true, error::LookupFault::missing_capability(src_depth)); return Err(SE_FAILED_LOOKUP); }
            if pivot_cap.is_null() { error::set_failed_lookup(false, error::LookupFault::missing_capability(pivot_depth)); return Err(SE_FAILED_LOOKUP); }
            let new_src = cspace::update_cap_data(true, src_badge, src_cap);
            let new_pivot = cspace::update_cap_data(true, pivot_badge, pivot_cap);
            if new_src.is_null() || new_pivot.is_null() { return Err(SE_ILLEGAL_OPERATION); }
            if dest_slot.index == src_slot.index && dest_slot.cnode_id == src_slot.cnode_id {
                // seL4 invokeCNodeRotate (slot1 == slot3): cteSwap(cap1, slot1,
                // cap2, slot2). Swap the CTEs (caps + MDB nodes) and install the
                // updated cap data.
                cspace::cte_swap(tid, src_slot, pivot_slot);
                cspace::cte_set_cap(tid, src_slot, new_pivot);
                cspace::cte_set_cap(tid, pivot_slot, new_src);
            } else {
                // seL4: cteMove(cap2, slot2, slot3); cteMove(cap1, slot1, slot2).
                cspace::cte_move(tid, new_pivot, pivot_slot, dest_slot);
                cspace::cte_move(tid, new_src, src_slot, pivot_slot);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

/// Delete the capability in `slot`, finalising the object if this was the last
/// capability to it.
/// seL4 `slotCapLongRunningDelete`: these cap kinds have embedded capability
/// entries, so their final capability becomes a zombie first.
pub(super) fn has_embedded_caps(cap: &Cap) -> bool {
    matches!(cap.kind(), ObjKind::Tcb(_) | ObjKind::CNode(_))
}

/// seL4 `finaliseCap`: returns the zombie type/count for a TCB or CNode cap.
pub(super) fn zombie_shape(cap: &Cap) -> (u8, u64) {
    match cap.kind() {
        ObjKind::Tcb(_) => (crate::cap::ZOMBIE_TCB, crate::cap::TCB_EMBEDDED_ENTRIES),
        ObjKind::CNode(_) => (cap.radix().max(0), 1u64 << cap.radix()),
        _ => (0, 0),
    }
}

/// seL4 `finaliseCap` for a TCB being deleted: unbind its notification and
/// scheduling context, then suspend the thread (seL4 finaliseCap(thread_cap)).
pub(super) fn prepare_tcb_finalise(tcb_id: u64) {
    if let Some(i) = object::idx(tcb_id) {
        if (*object::objs())[i].live && (*object::objs())[i].ty == object::ObjType::Tcb {
            let ntfn = object::tcb_bound_ntfn(tcb_id);
            if ntfn != 0 {
                object::tcb_set_bound_ntfn(tcb_id, 0);
                let _ = object::notification_unbind_tcb(ntfn);
            }
            let sc = object::tcb_sc(tcb_id);
            if sc != 0 {
                object::tcb_set_sc(tcb_id, 0);
                object::sc_unbind_tcb_by_sc(sc);
            }
        }
    }
    let bound = object::tcb_bound_tid(tcb_id);
    if bound >= 0 && (bound as usize) < sched::task_count() {
        let _ = sched::suspend_task(bound as usize);
    }
}

/// Delete one capability cell, finalising the object if this is the cap's
/// final reference (seL4 `cteDelete` -> `finaliseSlot` -> `emptySlot`).
/// `is_final` is the caller's `isFinalCapability(slot)` computed BEFORE the
/// CTE was emptied (seL4 passes `final = isFinalCapability(slot)`; there is no
/// global capability scan).
pub fn finalise_cap_value(cap: Cap, is_final: bool, tid: usize) {
    if cap.is_null() { return; }
    if cap.is_zombie() {
        let zt = cap.zombie_type();
        let n = cap.zombie_number();
        let obj = cap.zombie_ptr();
        reduce_zombie(obj, zt, n, tid);
        return;
    }
    if has_embedded_caps(&cap) {
        let (zt, n) = zombie_shape(&cap);
        let obj = crate::cap::obj_id_of(cap.kind());
        // Only the final capability turns into a zombie (seL4 finaliseCap
        // receives `final`); otherwise just drop this capability cell.
        if !is_final {
            return;
        }
        if let ObjKind::Tcb(_) = cap.kind() { prepare_tcb_finalise(obj); }
        reduce_zombie(obj, zt, n, tid);
        return;
    }
    finalise_cap(cap, is_final);
}

/// seL4 `reduceZombie`: delete the `n` embedded capability entries of the
/// zombie's object (TCB embedded CNode or CNode table), then destroy the
/// object and empty the zombie's slot when the count reaches zero.
pub(super) fn reduce_zombie(obj: u64, zombie_type: u8, mut n: u64, tid: usize) {
    while n > 0 {
        n -= 1;
        if zombie_type == crate::cap::ZOMBIE_TCB {
            // seL4 reduceZombie: the zombie points at the TCB's embedded
            // cte_t[] array; each step is cteDelete(&ctes[n-1], false):
            // isFinalCapability, finaliseCap, then emptySlot (MDB unlink).
            let base = match object::tcb_base_addr(obj) { Some(b) => b, None => break };
            let sr = cspace::SlotRef { cnode_id: base, index: n as usize };
            if sr.cap(0).is_null() { continue; }
            let is_final = cspace::is_final_capability(0, sr);
            let cap = cspace::empty_slot(0, sr);
            finalise_cap_value(cap, is_final, tid);
        } else {
            let sr = cspace::SlotRef { cnode_id: obj, index: n as usize };
            // seL4 reduceZombie skips empty slots (`if (cte->cap is null)
            // continue`): most CNode slots of a freshly deleted CNode are
            // empty, so checking the cap first avoids isFinalCapability +
            // emptySlot table lookups for every empty slot.
            if sr.cap(tid).is_null() { continue; }
            let is_final = cspace::is_final_capability(tid, sr);
            let cap = cspace::empty_slot(tid, sr);
            finalise_cap_value(cap, is_final, tid);
        }
    }
    let _ = object::destroy_by_kind(obj, match zombie_type {
        crate::cap::ZOMBIE_TCB => ObjKind::Tcb(obj),
        _ => ObjKind::CNode(obj),
    });
}

/// Insert a capability with an explicit MDB node (used for freshly retyped
/// objects where seL4 `insertNewCap` makes the cap revocable+firstBadged).
pub fn insert_cap_with_mdb(tid: usize, slot: cspace::SlotRef, cap: Cap, mdb: crate::cap::MdbNode) -> bool {
    match cspace::cnode_table(tid, slot.cnode_id) {
        Some(t) => t.insert_with_mdb(slot.index, cap, mdb),
        None => false,
    }
}

pub fn delete_slot(tid: usize, slot: cspace::SlotRef) {
    // seL4 cteDelete(slot, true): unlink the CTE from the MDB and finalise the
    // capability. cte_empty_with_final already checks the empty slot.
    empty_slot_and_finalise(tid, slot);
}

/// seL4 `cteDelete(slot, true)`: finalise the capability (while the CTE is
/// still linked in the MDB, so `isFinalCapability` sees its siblings), then
/// empty the slot.
pub fn empty_slot_and_finalise(tid: usize, slot: cspace::SlotRef) {
    // Single table resolution for isFinalCapability + emptySlot (seL4
    // cteDelete on a `cte_t *`), then finalise the removed capability.
    let (cap, is_final) = cspace::cte_empty_with_final(tid, slot);
    if cap.is_null() { return; }
    if has_embedded_caps(&cap) {
        if is_final {
            let (zt, n) = zombie_shape(&cap);
            let obj = crate::cap::obj_id_of(cap.kind());
            if let ObjKind::Tcb(_) = cap.kind() { prepare_tcb_finalise(obj); }
            reduce_zombie(obj, zt, n, tid);
        }
        return;
    }
    if cap.is_zombie() {
        let zt = cap.zombie_type();
        let n = cap.zombie_number();
        reduce_zombie(cap.zombie_ptr(), zt, n, tid);
        return;
    }
    finalise_cap(cap, is_final);
}

/// seL4 `Arch_finaliseCap`: detach a mapped table/IO page table from its
/// parent using the capability's own mapping fields (isMapped, mappedASID,
/// mappedAddress, level) before the object is destroyed.
pub(super) fn finalise_mapping(cap: Cap) {
    match cap.kind() {
        ObjKind::Frame(_) => {
            // seL4 Arch_finaliseCap(frame): unmap only this cap's recorded
            // mapping (VSpace VA / EPT GPA / IOMMU IOVA). A Frame cap carries
            // at most one mapping; derived copies are unmapped. Base/size come
            // from the cap itself (capFBasePtr / capFSize), never a registry.
            if cap.mapped() {
                let size = 1u64 << crate::cap::frame_size_bits(cap.frame_size() as u8);
                let phys = Some(crate::arch::va_to_pa(cap.frame_base()));
                match cap.map_type() {
                    crate::cap::MAP_VSPACE => {
                        let vs_id = mapped_vs_id(cap);
                        if let Some(root) = object::vspace_root(vs_id) {
                            let va = cap.mapped_vaddr();
                            let leaf_sz = crate::arch::probe_mapped_size(root, va);
                            let pa = crate::arch::probe_paddr(root, va).map(|p| p & !(size - 1));
                            if leaf_sz == size && (phys.is_none() || pa == phys) {
                                let _ = crate::arch::unmap_va(root, va);
                            }
                            object::note_vspace_mutation(root);
                        }
                    }
                    crate::cap::MAP_EPT => {
                        #[cfg(target_arch = "x86_64")]
                        {
                            let root = object::ept_pml4_by_ref(cap.mapped_asid());
                            if root != 0 {
                                let _ = crate::arch::ept_unmap(root, cap.mapped_vaddr());
                            }
                        }
                        #[cfg(target_arch = "aarch64")]
                        if let Some(root) = object::ept_pml4_pa(object::ept_pml4_by_ref(cap.mapped_asid())) {
                            let _ = crate::arch::stage2_unmap(root, cap.mapped_vaddr());
                        }
                    }
                    crate::cap::MAP_IOSPACE => {
                        #[cfg(target_arch = "x86_64")]
                        // seL4 Arch_finaliseCap(frame, X86_MappingIOSpace):
                        // unmapIOPage(cap) — the PCI request id is the cap's
                        // mapped ASID (capFMappedASID).
                        crate::vmm::iommu_unmap_iopage(cap.mapped_asid() as u16,
                            cap.mapped_vaddr(), cap.frame_base());
                    }
                    _ => {}
                }
            }
        }
        ObjKind::PageTable(id) => {
            if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(table_pa) = object::pagetable_pa(id) {
                    let vaddr = cap.mapped_vaddr();
                    // seL4 Arch_finaliseCap(page_table): unmapPageTable(asid,
                    // vptr, pt) finds the table in the tree by pointer for
                    // arm/riscv; x86 uses the cap type's level.
                    let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
                    let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                    if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
                }
            }
        }
        ObjKind::EptPdpt(id) | ObjKind::EptPd(id) | ObjKind::EptPt(id) => {
            #[cfg(target_arch = "x86_64")]
            if cap.ept_is_mapped() {
                let table_pa = object::ept_table_pa(id).unwrap_or(0);
                let pml4_id = object::ept_pml4_by_ref(cap.ept_mapped_asid());
                if pml4_id != 0 {
                    let root = pml4_id;
                    let level = match cap.kind() {
                        ObjKind::EptPdpt(_) => 1u32,
                        ObjKind::EptPd(_) => 2,
                        _ => 3,
                    };
                    let _ = crate::arch::ept_detach_table(root, level, cap.ept_mapped_addr(), table_pa);
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = (id, cap); }
        }
        ObjKind::IoPageTable(id) => {
            #[cfg(target_arch = "x86_64")]
            if cap.mapped() {
                let table_pa = object::iopt_pa(id).unwrap_or(0);
                let rid = cap.mapped_asid() as u16;
                let ioaddr = cap.mapped_vaddr();
                let level = cap.io_page_table_level();
                crate::vmm::iommu_delete_iopt(rid, ioaddr, level, table_pa);
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = (id, cap); }
        }
        ObjKind::IOSpace(_) => {
            // seL4 Arch_finaliseCap(io_space, final) -> unmapVTDContextEntry:
            // clear the PCI device's context entry when the final IOSpace
            // capability is deleted (master cap has rid 0 = no entry).
            #[cfg(target_arch = "x86_64")]
            if cap.io_space_pci_device() != 0 {
                crate::vmm::iommu_unmap_context(cap.io_space_pci_device() as u16);
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = cap; }
        }
        _ => {}
    }
}

/// Finalise an object when a capability to it is removed.
///
/// Mirrors seL4 `finaliseCap(cap, final, exposed)` (`src/object/objecttype.c`,
/// `src/arch/x86/object/objecttype.c`): `final` is `isFinalCapability(slot)`
/// (MDB neighbours only — no global capability scan anywhere on this path):
///   * Frame: `Arch_finaliseCap` unmaps the cap's own mapping whether or not
///     this is the final cap (`capFMappedASID` check has no `final` guard);
///     the object is destroyed only when `final`;
///   * PageTable: unmap and destruction are both gated on `final`;
///   * Untyped: seL4 `sameObjectAs(untyped) == false`, so `final` is always
///     true and `finaliseCap(untyped)` does nothing (children are only
///     revoked by an explicit CNode_Revoke);
///   * Endpoint / Notification / Reply / TCB / SchedContext / CNode / IRQ /
///     VSpace / IOMMU / EPT: seL4 does the object teardown only when `final`.
pub fn finalise_cap(cap: Cap, is_final: bool) {
    // Decode the capability kind once (seL4 finaliseCap switches on the cap
    // type once) and dispatch on it for both the mapping and object teardown.
    let kind = cap.kind();
    match kind {
        ObjKind::Untyped(_) => {
            // seL4 finaliseCap(untyped): nothing to do. The untyped region is
            // not memory-owned; its children are only revoked by CNode_Revoke.
        }
        ObjKind::Frame(id) => {
            // seL4 Arch_finaliseCap(frame): unmap regardless of `final`;
            // destroy only when this was the final capability.
            finalise_mapping(cap);
            if is_final { let _ = object::destroy_frame_final(id); }
        }
        ObjKind::PageTable(id) => {
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_pagetable_final(id);
            }
        }
        ObjKind::IoPageTable(id) => {
            // seL4 finaliseCap(io_page_table_cap): deleteIOPageTable only
            // when this is the final capability; the table page is kernel
            // object memory (cleared by destroy_by_kind).
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::EptPml4(id) => {
            // seL4 Arch_finaliseCap(ept_pml4_cap): deleteEPTASID(asid, ept)
            // with the cap's own mapped ASID (the ASID map stores the root
            // pointer, so no per-object side state is needed).
            if is_final {
                let asid = cap.ept_mapped_asid();
                if asid != 0 { object::delete_ept_asid(asid, id); }
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::EptPdpt(id) | ObjKind::EptPd(id) | ObjKind::EptPt(id) => {
            // seL4 Arch_finaliseCap(ept_pdpt/pd/pt_cap): unmap from the parent
            // EPT (finalise_mapping), then clear the table page.
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::IOSpace(id) => {
            // seL4 finaliseCap(io_space_cap): unmapVTDContextEntry on final
            // delete. The global VT-d root/context tables stay kernel state.
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::IoPort(_) => {
            // seL4 Arch_finaliseCap(io_port_cap) + Arch_postCapDeletion: clear
            // any VCPU I/O-bitmap mappings and free the port range in the
            // allocation bitmap (the cap itself carries the range).
            let first = cap.io_port_first();
            let last = cap.io_port_last();
            #[cfg(target_arch = "x86_64")]
            if is_final {
                for k in object::live_entry_addrs() {
                    if (*object::objs())[k].live && (*object::objs())[k].ty == object::ObjType::Vcpu {
                        let h = (*object::objs())[k].frame;
                        if h != 0 { let _ = crate::vmm::set_io_bitmap(h, first as u16, last as u16, true); }
                    }
                }
            }
            let _ = is_final;
            if is_final {
                object::ioport_set_range(first, last, false);
            }
        }
        _ => {
            if is_final {
                let id = crate::cap::obj_id_of(kind);
                if id != 0 {
                    finalise_mapping(cap);
                    let _ = object::destroy_by_kind(id, kind);
                }
            }
        }
    }
}
