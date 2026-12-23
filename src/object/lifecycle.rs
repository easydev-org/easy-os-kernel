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
    for t in 0..crate::sched::MAX_TASKS { record(&crate::sched::task_caps(t)); }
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
    let mut n = 0;
    for t in 0..crate::sched::MAX_TASKS {
        let caps = &mut crate::sched::task_caps_mut(t);
        n += caps.revoke_ids(&ids, 0);
    }
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            n += (*e.cnode).revoke_ids(&ids, 0);
        }
    }
    n
}

/// True if any live capability anywhere still references an object of `kind`.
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

/// Destroy an object: mark it dead, free its backing frames and revoke every
/// capability referencing it. Returns the number of capabilities revoked.
pub fn destroy(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    let i = match idx(id) { Some(i) => i, None => return 0 };
    let (frame, ty, region_len, from_untyped, vspace_root, scatter_frames, dead_va_slot, dead_refs, dead_fsize) = {
        if !(*objs())[i].live { return 0; }
        let dr = (*objs())[i].frame_refs;
        let dfs = (*objs())[i].frame_size;
        free_obj_slot(i);
        let vs = if (*objs())[i].ty == ObjType::SharedRegion { (*objs())[i].va_slot } else { 0 };
        let sf = core::mem::take(&mut (*rframes())[i]);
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
            if bound > 0 && (bound as usize) < crate::sched::MAX_TASKS {
                crate::sched::unbind_sc_from_task(bound as usize);
            }
            crate::object::sc_unbind_ntfn(id);
        }
        if t == ObjType::Tcb {
            let bound = (*objs())[i].tcb_tid;
            if bound > 0 && (bound as usize) < crate::sched::MAX_TASKS {
                let _ = crate::sched::kill_task(bound as usize);
            }
        }
        if t == ObjType::Vcpu {
            let h = (*objs())[i].mmio_base;
            if h != 0 { let _ = crate::vmm::destroy(h); }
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
            if target >= 0 && (target as usize) < crate::sched::MAX_TASKS {
                crate::sched::cancel_reply_target(target as usize, id);
            }
        }
        (*objs())[i].frame = 0;
        (*objs())[i].va_slot = 0;
        (*objs())[i].frame_size = 0;
        (f, t, rl, fu, vr, sf, vs, dr, dfs)
    };
    untyped_remove_child(id);
    if ty == ObjType::Ept && frame != 0 {
        crate::vmm::ept_destroy(frame);
        return crate::sched::revoke_object_everywhere(id);
    }
    if ty == ObjType::Iommu && frame != 0 {
        crate::vmm::iommu_destroy(frame);
        return crate::sched::revoke_object_everywhere(id);
    }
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
    if !scatter_frames.is_empty() {
        for &f in scatter_frames.iter() {
            crate::sched::unmap_frame_everywhere(f);
            pmm::free_frame(f);
        }
        #[cfg(target_arch = "riscv64")]
        if dead_va_slot != 0 { free_va_slot(dead_va_slot); }
        return n;
    }
    if frame != 0 && from_untyped {
        let pages = match ty {
            ObjType::Frame => core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE),
            ObjType::Tcb => 1 + (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
            ObjType::SchedContext => 1,
            ObjType::Endpoint | ObjType::Notification | ObjType::Reply | ObjType::CNode
            | ObjType::SharedPage | ObjType::IrqHandler | ObjType::VSpace => 1,
            _ => (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
        };
        for p in 0..pages {
            crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
        }
        clear_untyped_bits_for(frame, pages);
    } else if frame != 0 {
        match ty {
            ObjType::SharedRegion | ObjType::Untyped => {
                let pages = (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
                for p in 0..pages {
                    let f = frame + (p * pmm::FRAME_SIZE) as u64;
                    crate::sched::unmap_frame_everywhere(f);
                    pmm::free_frame(f);
                }
            }
            ObjType::Frame => {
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
    #[cfg(target_arch = "riscv64")]
    if dead_va_slot != 0 { free_va_slot(dead_va_slot); }
    n
}
