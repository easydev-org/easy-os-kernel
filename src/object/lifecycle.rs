//! Object subsystem: lifecycle / revocation / finalisation.

use super::*;
use crate::pmm;

/// Remove capability instance `root_id` and its whole derivation subtree from
/// every capability table (seL4 MDB revoke across CSpace trees).
pub fn revoke_cap_subtree(root_id: u64) -> usize {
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
    for t in 0..crate::sched::task_count() { record(&crate::sched::task_caps(t)); }
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            record(&*e.cnode);
        }
    }
    let mut ids: Vec<u64> = Vec::new();
    ids.push(root_id);
    let mut head = 0usize;
    while head < ids.len() {
        let cur = ids[head];
        head += 1;
        for &(parent, child) in children.iter() {
            if parent == cur && !ids.contains(&child) { ids.push(child); }
        }
        if ids.len() > 1_000_000 { break; }
    }
    // seL4 cteRevoke: remove every derived capability but KEEP the capability
    // at the revoked slot itself (root_id), so only descendants are cleared.
    let desc: Vec<u64> = ids.iter().copied().filter(|&id| id != root_id).collect();
    let mut n = 0;
    if !desc.is_empty() {
        for t in 0..crate::sched::task_count() {
            let caps = &mut crate::sched::task_caps_mut(t);
            n += caps.revoke_ids(&desc, 0);
        }
        unsafe {
            for i in 0..objs().len() {
                let e = &mut (*objs())[i];
                if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
                n += (*e.cnode).revoke_ids(&desc, 0);
            }
        }
    }
    n
}

/// True if any live capability anywhere still references an object of `kind`.
pub fn any_cap_to(kind: crate::cap::ObjKind) -> bool {
    let oid = crate::cap::obj_id_of(kind);
    if oid == 0 { return false; }
    let matches = |c: &crate::cap::Cap| c.kind != crate::cap::ObjKind::Empty && crate::cap::obj_id_of(c.kind) == oid;
    for t in 0..crate::sched::task_count() {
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
    let (frame, ty, region_len, from_untyped, vspace_root, dead_refs, dead_fsize, is_dev) = {
        if !(*objs())[i].live { return 0; }
        let dr = (*objs())[i].frame_refs;
        let dfs = (*objs())[i].frame_size;
        let is_dev = (*objs())[i].is_device;
        // seL4 deleteASID: return the VSpace's ASID to its pool while the
        // object entry is still live (before free_obj_slot).
        if (*objs())[i].ty == ObjType::VSpace {
            crate::object::vspace_free_asid(id);
        }
        free_obj_slot(i);
        let f = (*objs())[i].frame;
        let t = (*objs())[i].ty;
        let rl = (*objs())[i].mmio_len;
        let fu = (*objs())[i].from_untyped;
        let vr = if (*objs())[i].ty == ObjType::VSpace { (*objs())[i].mmio_base } else { 0 };
        if t == ObjType::CNode {
            let cp = (*objs())[i].cnode;
            (*objs())[i].cnode = core::ptr::null_mut();
            if !cp.is_null() { unsafe { drop(alloc::boxed::Box::from_raw(cp)); } }
        }
        if t == ObjType::SchedContext {
            let bound = (*objs())[i].sc_tcb;
            if bound > 0 && (bound as usize) < crate::sched::task_count() {
                crate::sched::unbind_sc_from_task(bound as usize);
            }
            crate::object::sc_unbind_ntfn(id);
        }
        if t == ObjType::Tcb {
            let bound = (*objs())[i].tcb_tid;
            if bound > 0 && (bound as usize) < crate::sched::task_count() {
                let _ = crate::sched::kill_task(bound as usize);
            }
        }
        if t == ObjType::IosSpace {
            let root = (*objs())[i].frame;
            if root != 0 { crate::vmm::iommu_destroy(root); }
        }
        if t == ObjType::EptPml4 {
            let root = (*objs())[i].frame;
            if root != 0 { crate::vmm::ept_destroy(root); (*objs())[i].frame = 0; }
        }
        if t == ObjType::EptPdpt || t == ObjType::EptPd || t == ObjType::EptPt {
            // seL4 finaliseCap: unmapEPTPageTable detaches the table from its
            // parent EPT and clears its memory before the page is freed.
            #[cfg(target_arch = "x86_64")]
            let (parent, gpa) = ((*objs())[i].ept_parent, (*objs())[i].ept_gpa);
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
                crate::pmm::free_frame(root);
                (*objs())[i].frame = 0;
            }
        }
        if t == ObjType::Vcpu {
            let h = (*objs())[i].mmio_base;
            let _ = crate::vmm::destroy(h);
            // Unlink from any TCB still referencing this VCPU.
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Tcb
                    && (*objs())[k].tcb_vcpu == id {
                    (*objs())[k].tcb_vcpu = 0;
                }
            }
        }
        if t == ObjType::IrqHandler {
            let irq = (*objs())[i].irq;
            for k in 0..objs().len() {
                if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Notification
                    && (*objs())[k].irq == irq
                {
                    (*objs())[k].irq = 255;
                }
            }
            // seL4 deletedIRQHandler: IRQ state returns to Inactive.
            if irq != 255 { crate::object::irq_set_active(irq, false); }
        }
        if t == ObjType::Notification {
            crate::sched::abort_notification_waiters(id);
        }
        if t == ObjType::Endpoint {
            if let Some(q) = endpoint_queue_by_index(i) {
                crate::sched::abort_endpoint_waiters(q);
            }
            if i < epq().len() {
                let p = (*epq())[i];
                (*epq())[i] = core::ptr::null_mut();
                free_ep_queue(p);
            }
        }
        if t == ObjType::Reply {
            let target = (*objs())[i].reply_to;
            if target >= 0 && (target as usize) < crate::sched::task_count() {
                crate::sched::cancel_reply_target(target as usize, id);
            }
        }
        (*objs())[i].frame = 0;
        (*objs())[i].frame_size = 0;
        (f, t, rl, fu, vr, dr, dfs, is_dev)
    };
    untyped_remove_child(id);
    if ty == ObjType::PageTable && frame != 0 {
        if !pagetable_borrowed(id) { pmm::free_meta_or_frame(frame); }
        return crate::sched::revoke_object_everywhere(id);
    }
    if vspace_root != 0 {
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
        let owns_frame = matches!(ty, ObjType::Frame | ObjType::PageTable | ObjType::VSpace
            | ObjType::Frame | ObjType::Tcb | ObjType::SchedContext);
        let pages = match ty {
            ObjType::Frame => core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE),
            ObjType::Tcb => 1 + (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
            ObjType::SchedContext => 1,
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
            ObjType::Frame => {
                // Frames created by the kernel outside any untyped (boot payload
                // module frames) are not PMM-owned; never free them here.
                if !from_untyped { return n; }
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
            _ => {
                crate::sched::unmap_frame_everywhere(frame);
                pmm::free_frame(frame);
            }
        }
    }
    n
}
