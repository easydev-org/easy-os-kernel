//! `op()` arms for the vspace subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_ALIGNMENT_ERROR, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR};
use crate::syscall::*;

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Option<u64> {
    let _ = a4;
    Some(match code {
        OP_MAP_FRAME => {
            // rdi = Frame cap slot. Map the frame (4 KiB / 2 MiB / 1 GiB) into the
            // caller's VSpace at a size-aligned VA and return that VA.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => {
                        // seL4 Page_Map: mapping rights bounded by the Frame cap
                        // rights (a read-only Frame cap maps read-only).
                        sched::map_frame_into_rights(tid, fid, c.rights).unwrap_or(ERR_OUT_OF_MEMORY)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_UNMAP_FRAME => {
            // rdi = Frame cap slot. Unmap that physical frame from the caller's
            // address space (VSpace map/unmap semantics) and return the number of
            // mappings cleared.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => {
                        let cr3 =  { sched::task_mut_ref(tid).cr3 };
                        if cr3 == 0 { return Some(ERR_INVALID_CAPABILITY); }
                        // Goes through vspace_unmap_in_root: drops frame refs and
                        // performs the synchronous TLB shootdown (revocation must
                        // be globally effective before returning).
                        crate::object::vspace_unmap_in_root(cr3, fid)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_MAP => {
            // a0 = VSpace cap slot, a1 = Frame cap slot, a2 = vaddr, a3 = rights
            // (map::READ|WRITE|USER; 0 => READ|WRITE|USER). Maps the frame into the
            // VSpace object's page tables through the VSpace cap (seL4 Page_Map).
            // seL4 Page_Map: the requested mapping rights must be covered by the
            // Frame capability's own rights (READ/WRITE); a read-only Frame cap
            // cannot be mapped writable.
            let fcap =  { sched::task_mut_ref(tid).caps.get(a1 as usize) };
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            // seL4 Page_Map: the VSpace capability must carry WRITE (mapping
            // modifies the address space) and READ (the mapping is usable).
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            let vk = vcap.map(|c| c.kind);
            let fk = fcap.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    let mut perms = a3;
                    if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER; }
                    let cr = fcap.unwrap().rights;
                    if (perms & crate::arch::map::READ) != 0 && !cr.contains(crate::cap::Rights::READ) {
                        return Some(ERR_MISSING_CAPABILITY);
                    }
                    if (perms & crate::arch::map::WRITE) != 0 && !cr.contains(crate::cap::Rights::WRITE) {
                        return Some(ERR_MISSING_CAPABILITY);
                    }
                    // A VSpace permission request always produces a user-accessible
                    // mapping (cap rights are READ/WRITE/GRANT; USER is implied).
                    perms |= crate::arch::map::USER;
                    let fsz = crate::object::frame_size(fid);
                    if fsz != 0 && a2 & (fsz - 1) != 0 { return Some(ERR_ALIGNMENT_ERROR); }
                    if crate::object::vspace_map_rights(vid, fid, a2, perms) { 0 } else { ERR_INVALID_STATE }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_UNMAP => {
            // seL4: mutating a VSpace requires WRITE on the VSpace capability.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            // a0 = VSpace cap slot, a1 = vaddr -> unmap that page (1/0).
            let vk =  { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    if crate::object::vspace_unmap_va(vid, a1) { 1 } else { 0 }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_PROTECT => {
            // seL4: mutating a VSpace requires WRITE on the VSpace capability.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            // a0 = VSpace cap slot, a1 = vaddr, a2 = rights -> 1/0.
            let vk =  { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    let mut perms = a2;
                    if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::USER; }
                    // USER is implied: the mapping stays user-accessible; only
                    // WRITE is toggled by the request.
                    perms |= crate::arch::map::USER;
                    if crate::object::vspace_protect(vid, a1, perms) { 1 } else { 0 }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_SPLIT => {
            // seL4: mutating a VSpace requires WRITE on the VSpace capability.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            // a0 = VSpace cap slot, a1 = vaddr inside a huge leaf -> 1/0.
            let vk =  { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    if crate::object::vspace_split(vid, a1) { 1 } else { 0 }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_UNMAP_FRAME => {
            // a0 = VSpace cap slot, a1 = Frame cap slot -> unmap every mapping of
            // that frame from the VSpace; returns count cleared. Goes through
            // object::vspace_unmap so frame refs are dropped AND a synchronous
            // TLB shootdown is performed (the old direct arch::unmap_frame_sized
            // skipped both).
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            let vk = vcap.map(|c| c.kind);
            let fk =  { sched::task_mut_ref(tid).caps.get(a1 as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    crate::object::vspace_unmap(vid, fid)
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_MAP_RANGE => {
            // a0 = VSpace cap slot (WRITE|READ), a1 = user ptr to u64 frame slots,
            // a2 = start VA, a3 = rights, a4 = count (1..=64). Each Frame cap
            // must cover the requested READ/WRITE (seL4 Page_Map: no
            // amplification); the batch is validated up front and all-or-nothing.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            let vid = match vcap.map(|c| c.kind) {
                Some(crate::cap::ObjKind::VSpace(vid)) => vid,
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let count = a4 as usize;
            if count == 0 || count > 64 { return Some(ERR_RANGE_ERROR); }
            let mut slots = [0u64; 64];
            if !read_user_words(tid, a1, count, &mut slots) { return Some(ERR_FAILED_LOOKUP); }
            let mut perms = a3;
            if perms == 0 {
                perms = crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER;
            }
            perms |= crate::arch::map::USER;
            let mut frames = [0u64; 64];
            for i in 0..count {
                let c = match  { sched::task_mut_ref(tid).caps.get(slots[i] as usize) } {
                    Some(c) => c,
                    None => return Some(ERR_INVALID_CAPABILITY),
                };
                let fid = match c.kind {
                    crate::cap::ObjKind::Frame(fid) => fid,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                };
                if (perms & crate::arch::map::READ) != 0 && !c.rights.contains(crate::cap::Rights::READ) {
                    return Some(ERR_MISSING_CAPABILITY);
                }
                if (perms & crate::arch::map::WRITE) != 0 && !c.rights.contains(crate::cap::Rights::WRITE) {
                    return Some(ERR_MISSING_CAPABILITY);
                }
                frames[i] = fid;
            }
            let n = crate::object::vspace_map_range(vid, &frames[..count], a2, perms);
            if n == count as u64 { n } else { ERR_INVALID_STATE }
        }
        OP_VSPACE_UNMAP_RANGE => {
            // a0 = VSpace cap slot (WRITE|READ), a1 = start VA, a2 = count of
            // consecutive 4 KiB pages. One synchronous shootdown for the range.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            let vid = match vcap.map(|c| c.kind) {
                Some(crate::cap::ObjKind::VSpace(vid)) => vid,
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            crate::object::vspace_unmap_range(vid, a1, a2)
        }
        OP_VSPACE_PROTECT_RANGE => {
            // a0 = VSpace cap slot (WRITE|READ), a1 = start VA, a2 = count,
            // a3 = rights. One synchronous shootdown for the range.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            let vid = match vcap.map(|c| c.kind) {
                Some(crate::cap::ObjKind::VSpace(vid)) => vid,
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let mut perms = a3;
            if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::USER; }
            perms |= crate::arch::map::USER;
            crate::object::vspace_protect_range(vid, a1, a2, perms)
        }
        OP_VSPACE_PT_AT => {
            // a0 = VSpace cap slot (READ), a1 = level (0=root..3=PT), a2 = vaddr
            // -> physical PA of the page-table page at that level covering
            // vaddr, or ERR_FAILED_LOOKUP. Exposes the VSpace's lower page tables to
            // ring 3 (VSpace/PageTable split).
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let root = match crate::object::vspace_root(vid) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) };
            let level = a1;
            if level > 3 { return Some(ERR_RANGE_ERROR); }
            crate::arch::pt_table_at(root, level, a2).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_VSPACE_PT_CAP => {
            // a0 = VSpace cap slot (READ), a1 = level (0..3), a2 = vaddr ->
            // cap slot of a borrowed PageTable object for the existing table.
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let root = match crate::object::vspace_root(vid) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) };
            let level = a1;
            if level > 3 { return Some(ERR_RANGE_ERROR); }
            let pa = match crate::arch::pt_table_at(root, level, a2) { Some(p) => p, None => return Some(ERR_FAILED_LOOKUP) };
            let ptid = match crate::object::create_pagetable_borrowed(pa, level) { Some(id) => id, None => return Some(ERR_OUT_OF_MEMORY) };
            match  { sched::task_mut_ref(tid).caps.mint(
                crate::cap::ObjKind::PageTable(ptid),
                crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                Some(s) => s as u64,
                None => { let _ = crate::object::destroy(ptid); ERR_INVALID_CAPABILITY }
            }
        }
        OP_VSPACE_EXPLICIT => {
            // a0 = VSpace cap (WRITE), a1 = 1 explicit / 0 implicit.
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if crate::object::vspace_set_explicit(vid, a1 != 0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_VSPACE_ATTACH_PT => {
            // a0 = VSpace cap (WRITE), a1 = level (1..3), a2 = vaddr, a3 = PageTable cap slot (READ).
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let root = match crate::object::vspace_root(vid) { Some(r) => r, None => return Some(ERR_FAILED_LOOKUP) };
            let child_pa = match  { sched::task_mut_ref(tid).caps.get(a3 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match crate::object::pagetable_pa(id) { Some(pa) => pa, None => return Some(ERR_FAILED_LOOKUP) },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let level = a1;
            if level == 0 || level > 3 { return Some(ERR_RANGE_ERROR); }
            if !crate::arch::attach_table(root, level, a2, child_pa) { return Some(ERR_INVALID_STATE); }
            // A page table installed into a VSpace is owned by it from now on:
            // mark the PageTable object borrowed so destroying the cap cannot
            // free a page the VSpace still references.
            if let Some(c) =  { sched::task_mut_ref(tid).caps.get(a3 as usize) } {
                if let crate::cap::ObjKind::PageTable(id) = c.kind {
                    crate::object::mark_pagetable_borrowed(id);
                }
            }
            0
        }
        _ => return None,
    })
}
