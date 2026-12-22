//! Object subsystem: virt.

use super::*;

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

/// Borrow an existing page-table page (owned by a VSpace) as a PageTable
/// object: `pa` is the table page, `level` 0..3. The object does not own the
/// page (destroying it will not free the frame; the VSpace still owns it).
pub fn create_pagetable_borrowed(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::PageTable, frame: pa, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_vspace: 0, tcb_cspace: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 0x100 | (level & 0x7), va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut(), badge: 0 };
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

/// Physical address of a PageTable object's table page.
pub fn pagetable_pa(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}

/// Physical address of an Iommu (DMA domain) object's root table.
pub fn iommu_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Iommu { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}

/// Physical address of an Ept object's root table.
pub fn ept_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Ept { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}
