//! Object subsystem: virt.
#![allow(dead_code)]

use super::*;

/// Frame object id whose physical range contains `phys`.
pub fn frame_for_phys(phys: u64) -> Option<u64> {
    crate::object::vspace::frame_id_by_phys(phys)
}

/// The PML4 root address of a VSpace object.
/// Set the level (0..3) of a PageTable object.
pub fn pagetable_set_level(id: u64, level: u64) -> bool {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
                (*objs())[i].frame_size = level;
                true
            } else { false }
        },
        None => false,
    }
}

/// Level (0=root .. 3=PT) of a PageTable object; defaults to 3 (leaf PT)
/// when the object was not explicitly configured via PT_M_LEVEL.
pub fn pagetable_level(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
                let l = (*objs())[i].frame_size & 0x7;
                Some(if l > 3 { 3 } else { l })
            } else { None }
        },
        None => None,
    }
}

/// Register a page-table page that the paging walker just allocated as a live
/// PageTable object (level 0=root..3=PT) so the kernel's implicit intermediate
/// tables are first-class PageTable objects in the object table (the
/// VSpace/PageTable split): ring 3 can look them up by physical address with
/// VSPACE_PT_CAP / PT_* methods, and the object is revoked when the VSpace is
/// destroyed. The VSpace still owns/frees the frame (borrowed flag set), so the
/// object does not free it on destroy.
pub fn register_pagetable_page(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
    // The kernel's boot page tables are built before pmm::init on aarch64
    // (mmu_on runs before the PMM/heap exist): skip registration then, the
    // boot root is not a user VSpace anyway.
    if crate::pmm::ram_top() == 0 { return None; }
    // Reuse an existing object for the same page/level if already registered.
     {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::PageTable && e.frame == pa
                && ((e.frame_size & 0x100) != 0) && ((e.frame_size & 0x7) == (level & 0x7)) {
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    create_pagetable_borrowed(pa, level)
}

/// Remove PageTable objects whose table page belongs to a VSpace being
/// destroyed (called from free_user_space before the frames are freed).
pub fn forget_pagetable_pages() {
    if crate::pmm::ram_top() == 0 { return; }
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if e.live && e.ty == ObjType::PageTable && ((e.frame_size & 0x100) != 0) {
                e.live = false;
                e.ty = ObjType::Endpoint;
                e.frame = 0;
                e.frame_size = 0;
                if *LIVE_OBJS.get() > 0 { *LIVE_OBJS.get() -= 1; }
                if i < *OBJ_HINT.get() { *OBJ_HINT.get() = i; }
            }
        }
    }
}

/// Drop the borrowed PageTable object (if any) for table page `pa` when its
/// VSpace is being torn down and the page is about to be freed.
pub fn forget_pagetable_page(pa: u64) {
    if pa == 0 || crate::pmm::ram_top() == 0 { return; }
    unsafe {
    for i in 0..objs().len() {
        let e = &mut (*objs())[i];
        if e.live && e.ty == ObjType::PageTable && e.frame == pa && ((e.frame_size & 0x100) != 0) {
            e.live = false;
            e.ty = ObjType::Endpoint;
            e.frame = 0;
            e.frame_size = 0;
            if *LIVE_OBJS.get() > 0 { *LIVE_OBJS.get() -= 1; }
            if i < *OBJ_HINT.get() { *OBJ_HINT.get() = i; }
        }
    }
    }
}

/// Borrow an existing page-table page (owned by a VSpace) as a PageTable
/// object: `pa` is the table page, `level` 0..3. The object does not own the
/// page (destroying it will not free the frame; the VSpace still owns it).
pub fn create_pagetable_borrowed(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                let mut e = DEAD;
                e.live = true; e.ty = ObjType::PageTable; e.frame = pa;
                e.frame_size = 0x100 | (level & 0x7);
                (*objs())[i] = e;
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Mark a PageTable object as borrowed (the VSpace owns its page now, so
/// destroying the PageTable cap must not free the frame).
pub fn mark_pagetable_borrowed(id: u64) {
    if let Some(i) = idx(id) {
         {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
                (*objs())[i].frame_size |= 0x100;
            }
        }
    }
}

/// True if a PageTable object borrows a VSpace-owned table page (destroy must
/// not free the frame).
pub fn pagetable_borrowed(id: u64) -> bool {
    match idx(id) {
        Some(i) =>  {
            (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable && ((*objs())[i].frame_size & 0x100) != 0
        },
        None => false,
    }
}

/// Record that explicit PageTable object `id` is mapped into VSpace `vs` at `vaddr`.
pub fn pagetable_set_mapped(id: u64, vs_id: u64, vaddr: u64) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
            (*objs())[i].pt_parent_vspace = vs_id;
            (*objs())[i].pt_mapped_addr = vaddr;
        }
    }
}
/// Clear the recorded PageTable -> VSpace mapping.
pub fn pagetable_clear_mapped(id: u64) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live {
            (*objs())[i].pt_parent_vspace = 0;
            (*objs())[i].pt_mapped_addr = 0;
        }
    }
}
pub fn pagetable_mapped(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable => {
            let p = (*objs())[i].pt_parent_vspace;
            if p != 0 { Some((p, (*objs())[i].pt_mapped_addr)) } else { None }
        }
        _ => None,
    }
}
/// Record the IOSpace object id under which an IOPageTable is mapped.
pub fn iopt_set_ios(id: u64, ios_id: u64) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IoPageTable {
            (*objs())[i].iopt_ios = ios_id;
        }
    }
}
pub fn iopt_ios(id: u64) -> u64 {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IoPageTable => (*objs())[i].iopt_ios,
        _ => 0,
    }
}

/// True when `pa` is the table page of a live PageTable object carved from an
/// untyped (so the VSpace must not free it to the PMM on destroy).
pub fn pagetable_is_untyped_page(pa: u64) -> bool {
    if pa == 0 { return false; }
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::PageTable && e.from_untyped && e.frame == pa {
            return true;
        }
    }
    false
}

/// Physical address of a PageTable object's table page.
pub fn pagetable_pa(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}

/// Find the PageTable object registered for physical page `pa` at `level`, or
/// create a borrowed one (used to expose userImagePaging caps for the root
/// task image's page tables).
pub fn pagetable_object_by_pa(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 { return None; }
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::PageTable && e.frame == pa && (e.frame_size & 0x100) != 0 {
            return Some(OBJ_ID_BASE + (i as u64) + 1);
        }
    }
    create_pagetable_borrowed(pa, level)
}

/// seL4 X86 IOPageTable capability state: raw `mapped`/`mapped_asid` (IOASID
/// = PCI requester id), `mapped_vaddr` (I/O address), and `radix` (level:
/// 0 = context root / first-level, N = second-level table level).
pub fn iopt_state(id: u64) -> Option<(bool, u16, u64, u8)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IoPageTable => {
            let e = &(*objs())[i];
            Some((e.mmio_base != 0, (e.mmio_base & 0xffff) as u16, e.mmio_len, e.tcb_tid as u8))
        }
        _ => None,
    }
}
/// Mark an IOPageTable cap as mapped to `rid` at `ioaddr` / `level`.
pub fn iopt_set_mapped(id: u64, mapped: bool, rid: u16, ioaddr: u64, level: u8) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IoPageTable {
            let e = &mut (*objs())[i];
            if mapped {
                e.mmio_base = (rid as u64) | 1;
                e.mmio_len = ioaddr;
                e.tcb_tid = level as i32;
            } else {
                e.mmio_base = 0; e.mmio_len = 0; e.tcb_tid = -1;
            }
        }
    }
}

/// Backing page physical address of an IOPageTable object.
pub fn iopt_pa(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IoPageTable => {
            let f = (*objs())[i].frame;
            if f != 0 { Some(f) } else { None }
        }
        _ => None,
    }
}

pub fn vcpu_read_reg(id: u64, field: u64) -> Option<u64> {
    let h = vcpu_handle(id)?;
    crate::vmm::vcpu_read_reg(h, field as u32)
}
pub fn vcpu_write_reg(id: u64, field: u64, val: u64) -> bool {
    match vcpu_handle(id) { Some(h) => crate::vmm::vcpu_write_reg(h, field as u32, val), None => false }
}
