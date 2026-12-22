//! Object subsystem: lifecycle.

use super::*;
use crate::pmm;

/// Remove capability instance `root_id` and its whole derivation subtree from
/// every task's capability table (seL4 MDB revoke across CSpace trees). The
/// derivation tree is the `parent_id` chain on each `Cap`; we collect the
/// descendant id set with a fixpoint over the live tables, then clear those
/// caps in each table. Returns the total number of capabilities revoked.
pub fn revoke_cap_subtree(root_id: u64) -> usize {
    use alloc::vec::Vec;
    if root_id == 0 { return 0; }
    // One pass over every capability table (tasks + CNode objects) to build the
    // child adjacency of the derivation tree, then BFS from root_id. This is
    // O(total caps) instead of the former fixed-point O(total caps^2).
    let mut children: Vec<(u64, u64)> = Vec::new();
    let mut count = 0usize;
    let mut record = |caps: &crate::cap::CapTable| {
        let cap = caps.capacity();
        for s in 0..cap {
            if let Some(c) = caps.get(s) {
                if c.kind == crate::cap::ObjKind::Empty { continue; }
                count += 1;
                if c.parent_id != 0 { children.push((c.parent_id, c.id)); }
            }
        }
    };
    for t in 0..crate::sched::MAX_TASKS {
        record(&crate::sched::task_caps(t));
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            record(&*e.cnode);
        }
    }
    // BFS over the parent->child edges. Linear scan per frontier is fine for
    // the small derivation trees; the total work is bounded by count * depth
    // and in practice each cap is visited once (no re-scan of unrelated caps).
    let mut ids: Vec<u64> = Vec::new();
    ids.push(root_id);
    let mut head = 0usize;
    while head < ids.len() {
        let cur = ids[head];
        head += 1;
        for &(parent, child) in children.iter() {
            if parent == cur && !ids.contains(&child) {
                ids.push(child);
            }
        }
        if ids.len() > 1_000_000 { break; }
    }
    let mut n = 0;
    let pred = |id: u64| ids.contains(&id);
    for t in 0..crate::sched::MAX_TASKS {
        let caps = &mut crate::sched::task_caps_mut(t);
        n += caps.revoke_descendants(root_id, &pred);
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            n += (*e.cnode).revoke_descendants(root_id, &pred);
        }
    }
    n
}

/// Revoke every capability derived from `root_id` (the cap in the root slot
/// itself is preserved; seL4 CNode_Revoke semantics).
#[allow(dead_code)]
pub fn revoke_cap_descendants(root_id: u64) -> usize {
    use alloc::vec::Vec;
    if root_id == 0 { return 0; }
    let mut children: Vec<(u64, u64)> = Vec::new();
    let mut record = |caps: &crate::cap::CapTable| {
        let cap = caps.capacity();
        for s in 0..cap {
            if let Some(c) = caps.get(s) {
                if c.kind == crate::cap::ObjKind::Empty { continue; }
                if c.parent_id != 0 { children.push((c.parent_id, c.id)); }
            }
        }
    };
    for t in 0..crate::sched::MAX_TASKS { record(&crate::sched::task_caps(t)); }
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            record(&*e.cnode);
        }
    }
    let mut ids: Vec<u64> = Vec::new();
    let mut head = 0usize;
    while head < children.len() {
        let (parent, child) = children[head];
        head += 1;
        if parent == root_id || ids.contains(&parent) {
            if child != root_id && !ids.contains(&child) { ids.push(child); }
        }
    }
    if ids.is_empty() { return 0; }
    let mut n = 0;
    let pred = |id: u64| ids.contains(&id);
    for t in 0..crate::sched::MAX_TASKS {
        let caps = &mut crate::sched::task_caps_mut(t);
        n += caps.revoke_descendants(root_id, &pred);
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            n += (*e.cnode).revoke_descendants(root_id, &pred);
        }
    }
    n
}

/// True if any live capability anywhere still references an object of `kind`
/// (same object kind+id). Used by CNode_Delete to finalise an object when its
/// last capability is removed (seL4 finalise).
pub fn any_cap_to(kind: crate::cap::ObjKind) -> bool {
    let oid = crate::cap::obj_id_of(kind);
    if oid == 0 { return false; }
    let matches = |c: &crate::cap::Cap| c.kind != crate::cap::ObjKind::Empty && crate::cap::obj_id_of(c.kind) == oid;
    for t in 0..crate::sched::MAX_TASKS {
        let caps = crate::sched::task_caps(t);
        let cap = caps.capacity();
        for s in 0..cap { if let Some(c) = caps.get(s) { if matches(&c) { return true; } } }
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            let caps = &*e.cnode;
            let cap = caps.capacity();
            for s in 0..cap { if let Some(c) = caps.get(s) { if matches(&c) { return true; } } }
        }
    }
    false
}

/// Destroy an object: mark it dead, free its frame (for shared pages), and
/// revoke every capability in every task that references it. Returns the number
/// of capabilities revoked.
pub fn destroy(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    let i = match idx(id) {
        Some(i) => i,
        None => return 0,
    };
    let (frame, ty, region_len, from_untyped, vspace_root, scatter_frames, dead_va_slot, dead_refs, dead_fsize) =  {
        if !(*objs())[i].live {
            return 0;
        }
        let dr = (*objs())[i].frame_refs;
        let dfs = (*objs())[i].frame_size;
        free_obj_slot(i);
        let vs = if (*objs())[i].ty == ObjType::SharedRegion { (*objs())[i].va_slot } else { 0 };
        // Move the scatter frame list out (if any) so we can free those exact frames.
        let sf = core::mem::take(&mut (*rframes())[i]);
        let f = (*objs())[i].frame;
        let t = (*objs())[i].ty;
        let rl = (*objs())[i].mmio_len;
        let fu = (*objs())[i].from_untyped;
        let vr = if (*objs())[i].ty == ObjType::VSpace { (*objs())[i].mmio_base } else { 0 };
        // Deleting a CNode drops its capability table (all caps in it are
        // revoked with the object; the derivation tree cleanup follows below).
        if t == ObjType::CNode {
            let cp = (*objs())[i].cnode;
            (*objs())[i].cnode = core::ptr::null_mut();
            if !cp.is_null() {
                unsafe { drop(alloc::boxed::Box::from_raw(cp)); }
            }
        }
        // Deleting a SchedContext unbinds it from its task (seL4: the thread
        // loses its scheduling context and becomes passive/unbounded).
        if t == ObjType::SchedContext {
            let bound = (*objs())[i].sc_tcb;
            if bound > 0 && (bound as usize) < crate::sched::MAX_TASKS {
                crate::sched::unbind_sc_from_task(bound as usize);
            }
        }
        // Deleting a TCB object destroys the thread bound to it (seL4 TCB
        // finalise: the thread is removed from scheduling and its wait queues).
        if t == ObjType::Tcb {
            let bound = (*objs())[i].tcb_tid;
            if bound > 0 && (bound as usize) < crate::sched::MAX_TASKS {
                let _ = crate::sched::kill_task(bound as usize);
            }
        }
        // Deleting a Vcpu object releases its kernel-side VMX resources (VMCS,
        // bitmaps, host stack frames) and frees the vmm side-table slot.
        if t == ObjType::Vcpu {
            let h = (*objs())[i].mmio_base;
            if h != 0 { let _ = crate::vmm::destroy(h); }
        }
        // Deleting an IRQHandler detaches any Notification bound to its IRQ line
        // (seL4: finalising the handler removes the IRQ binding).
        if t == ObjType::IrqHandler {
            let irq = (*objs())[i].irq;
             {
                for k in 0..objs().len() {
                    if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Notification
                        && (*objs())[k].irq == irq
                    {
                        (*objs())[k].irq = 255;
                    }
                }
            }
        }
        // Deleting a Notification aborts a thread blocked waiting on it (seL4:
        // finalising a Notification wakes the waiting thread with a fault/error
        // result). The single registered waiter is recorded in Entry.waiter.
        if t == ObjType::Notification {
            let w = (*objs())[i].waiter;
            (*objs())[i].waiter = -1;
            if w >= 0 && (w as usize) < crate::sched::MAX_TASKS {
                crate::sched::abort_notification_waiter(w as usize);
            }
        }
        // Destroying an endpoint wakes every blocked sender/receiver queued on
        // it (seL4: deleting an endpoint aborts blocked threads). Its wait
        // queues live in the per-object EPQ side table.
        if (*objs())[i].ty == ObjType::Endpoint {
            if let Some(q) = endpoint_queue_by_index(i) {
                crate::sched::abort_endpoint_waiters(q);
            }
            // Release the per-endpoint wait-queue heap object and clear the
            // side-table pointer so the slot can be reused cleanly.
            if i < epq().len() {
                let p = (*epq())[i];
                (*epq())[i] = core::ptr::null_mut();
                free_ep_queue(p);
            }
        }
        (*objs())[i].frame = 0;
        (*objs())[i].va_slot = 0;
        (*objs())[i].frame_size = 0;
        (f, t, rl, fu, vr, sf, vs, dr, dfs)
    };
    // Free an EPT / Iommu object's whole table tree (root + reachable tables).
    if ty == ObjType::Ept && frame != 0 {
        crate::vmm::ept_destroy(frame);
        let n = crate::sched::revoke_object_everywhere(id);
        return n;
    }
    if ty == ObjType::Iommu && frame != 0 {
        crate::vmm::iommu_destroy(frame);
        let n = crate::sched::revoke_object_everywhere(id);
        return n;
    }
    if ty == ObjType::PageTable && frame != 0 {
        if !pagetable_borrowed(id) { pmm::free_meta_or_frame(frame); }
        let n = crate::sched::revoke_object_everywhere(id);
        return n;
    }
    // Free a VSpace's page-table root and any tables it holds (allocated
    // separately from the untyped backing page).
    if vspace_root != 0 {
        // Detach every task still pointing at this root BEFORE freeing its
        // page-table frames, so no task is left with a stale cr3 into reused
        // frames (page-table reuse/UAF).
        crate::sched::detach_vspace(vspace_root);
        crate::arch::free_user_space(vspace_root);
        forget_vspace(vspace_root);
    }
    let n = crate::sched::revoke_object_everywhere(id);
    if !scatter_frames.is_empty() {
        // Non-contiguous region: unmap + free each recorded frame.
        for &f in scatter_frames.iter() {
            crate::sched::unmap_frame_everywhere(f);
            pmm::free_frame(f);
        }
        #[cfg(target_arch = "riscv64")]
        if dead_va_slot != 0 { free_va_slot(dead_va_slot); }
        let _ = dead_va_slot;
        return n;
    }
    if frame != 0 && from_untyped {
        // Carved from untyped: unmap but do NOT free the frames (the untyped owns
        // them). Frame/Tcb/SchedContext occupy one page; a SharedRegion occupies
        // region_len/FRAME_SIZE.
        let pages = match ty {
            ObjType::Frame => core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE),
            // A TCB retyped from untyped also reserved its kernel-stack pages
            // immediately after the object page (KSTACK bytes): release both so
            // the whole untyped range can be retyped again (seL4 Untyped_Revoke).
            ObjType::Tcb => 1 + (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
            ObjType::SchedContext => 1,
            ObjType::Endpoint | ObjType::Notification | ObjType::Reply | ObjType::CNode
            | ObjType::SharedPage | ObjType::IrqHandler | ObjType::VSpace => 1,
            _ => (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
        };
        for p in 0..pages {
            crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
        }
        // Retype-on-demand reclaim: clear this range's bits in whichever untyped
        // owns the physical memory, so the pages can be retyped again later.
        clear_untyped_bits_for(frame, pages);
    } else if frame != 0 {
        match ty {
            // SharedRegion and Untyped own a contiguous physical range: unmap and
            // free every page of it.
            ObjType::SharedRegion | ObjType::Untyped => {
                let pages = (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
                for p in 0..pages {
                    let f = frame + (p * pmm::FRAME_SIZE) as u64;
                    crate::sched::unmap_frame_everywhere(f);
                    pmm::free_frame(f);
                }
            }
            // Frame: a PMM-backed Frame (OBJ_CREATE type 6) owns its page.
            // seL4-style teardown: destroying the last Frame cap does NOT walk
            // every task's page tables; if the frame is still mapped (frame_refs
            // > 0) it stays alive until the last unmap drops the refcount to 0
            // (deferred_free). Callers must unmap before/after destroy; a leaked
            // mapping keeps the page valid-but-orphaned instead of UAF/dangling PTE.
            ObjType::Frame => {
                // dead_refs was captured before marking the object dead.
                if dead_refs > 0 {
                    defer_free_frame(frame, dead_fsize);
                } else {
                    let fsz = if dead_fsize == 0 { FRAME_SIZE_SMALL } else { dead_fsize };
                    let pages = (fsz / pmm::FRAME_SIZE as u64) as usize;
                    for p in 0..pages {
                        crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
                    }
                    for p in 0..pages {
                        pmm::free_frame(frame + (p * pmm::FRAME_SIZE) as u64);
                    }
                }
            }
            // SharedPage owns a single frame.
            _ => {
                crate::sched::unmap_frame_everywhere(frame);
                pmm::free_frame(frame);
            }
        }
    }
    // Recycle the VA slot only on riscv64, where Sv39 has ~384 slots below the
    // 39-bit user VA limit and concurrent fs clients otherwise exhaust them.
    // On x86/aarch64 the slot space is huge; recycling there reuses a VA while
    // other tasks' PCID-tagged TLB entries may still point at the old frame
    // (unmap_frame only invlpg's the active address space), which showed up as
    // rare cross-client data mismatches in fs_conc_regress on x86.
    #[cfg(target_arch = "riscv64")]
    if dead_va_slot != 0 { free_va_slot(dead_va_slot); }
    let _ = dead_va_slot;
    n
}
