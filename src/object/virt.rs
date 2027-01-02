//! Object subsystem: virt.
#![allow(dead_code)]

use super::*;

/// Set the level (0..3) of a PageTable object.
pub fn pagetable_set_level(id: u64, level: u64) -> bool {
    match crate::object::pagetable_lookup(id) {
        Some((_, borrowed)) => crate::object::pagetable_register(id, level, borrowed, !borrowed && !crate::object::pagetable_is_untyped_page_raw(id)),
        None => false,
    }
}

/// Level (0=root .. 3=PT) of a PageTable object; defaults to 3 (leaf PT)
/// when the object was not explicitly configured via PT_M_LEVEL.
pub fn pagetable_level(id: u64) -> Option<u64> {
    crate::object::pagetable_lookup(id).map(|(l, _)| if l > 3 { 3 } else { l })
}

/// Register a page-table page that the paging walker just allocated as a live
/// PageTable object (level 0=root..3=PT) so the kernel's implicit intermediate
/// tables are first-class PageTable objects (the VSpace/PageTable split): ring
/// 3 can look them up by physical address with VSPACE_PT_CAP / PT_* methods,
/// and the object is revoked when the VSpace is destroyed. The VSpace still
/// owns/frees the frame (borrowed flag set), so the object does not free it.
pub fn register_pagetable_page(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
    // The kernel's boot page tables are built before pmm::init on aarch64
    // (mmu_on runs before the PMM/heap exist): skip registration then, the
    // boot root is not a user VSpace anyway.
    if crate::pmm::ram_top() == 0 { return None; }
    if let Some((l, borrowed)) = crate::object::pagetable_lookup(pa) {
        if borrowed && l == (level & 0x7) { return Some(pa); }
    }
    create_pagetable_borrowed(pa, level)
}

/// Remove PageTable objects whose table page belongs to a VSpace being
/// destroyed (called from free_user_space before the frames are freed).
pub fn forget_pagetable_pages() {
    if crate::pmm::ram_top() == 0 { return; }
    let mut victims: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    crate::object::pagetable_for_each(|pa, _l, borrowed| {
        if borrowed { victims.push(pa); }
    });
    for pa in victims { let _ = crate::object::pagetable_unregister(pa); }
}

/// Drop the borrowed PageTable object (if any) for table page `pa` when its
/// VSpace is being torn down and the page is about to be freed.
pub fn forget_pagetable_page(pa: u64) {
    if pa == 0 || crate::pmm::ram_top() == 0 { return; }
    // Callers (free_user_space walks) pass the page's physical address; the
    // PageTable registry is keyed by the object id (kernel pointer).
    let id = crate::arch::pa_to_va(pa);
    if let Some((_, borrowed)) = crate::object::pagetable_lookup(id) {
        if borrowed { let _ = crate::object::pagetable_unregister(id); }
    }
}

/// Borrow an existing page-table page (owned by a VSpace) as a PageTable
/// object: `pa` is the table page, `level` 0..3. The object does not own the
/// page (destroying it will not free the frame; the VSpace still owns it).
pub fn create_pagetable_borrowed(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
    if !crate::object::pagetable_register(pa, level, true, false) { return None; }
    Some(pa)
}

/// Mark a PageTable object as borrowed (the VSpace owns its page now, so
/// destroying the PageTable cap must not free the frame).
pub fn mark_pagetable_borrowed(id: u64) {
    if let Some((l, _)) = crate::object::pagetable_lookup(id) {
        crate::object::pagetable_register(id, l, true, false);
    }
}

/// True if a PageTable object borrows a VSpace-owned table page (destroy must
/// not free the frame).
pub fn pagetable_borrowed(id: u64) -> bool {
    crate::object::pagetable_lookup(id).map(|(_, b)| b).unwrap_or(false)
}

/// True when `pa` is the table page of a live PageTable object carved from an
/// untyped (so the VSpace must not free it to the PMM on destroy).
pub fn pagetable_is_untyped_page(pa: u64) -> bool {
    crate::object::pagetable_is_untyped_page_raw(pa)
}

/// Physical address of a PageTable object's table page.
pub fn pagetable_pa(id: u64) -> Option<u64> {
    if crate::object::pagetable_is_live(id) { Some(crate::arch::va_to_pa(id)) } else { None }
}

/// Find the PageTable object registered for physical page `pa` at `level`, or
/// create a borrowed one (used to expose userImagePaging caps for the root
/// task image's page tables).
pub fn pagetable_object_by_pa(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 { return None; }
    let id = crate::arch::pa_to_va(pa);
    if let Some((_, true)) = crate::object::pagetable_lookup(id) { return Some(id); }
    create_pagetable_borrowed(id, level)
}

/// Borrow a page-table page identified by its kernel pointer (the value
/// `pt_table_at` returns). seL4's lookupPTSlot returns the pte/table pointer
/// directly; no paddr round-trip.
pub fn pagetable_object_at(id: u64, level: u64) -> Option<u64> {
    if id == 0 { return None; }
    if let Some((_, true)) = crate::object::pagetable_lookup(id) { return Some(id); }
    create_pagetable_borrowed(id, level)
}

/// Backing page physical address of an IOPageTable object. The caller holds
/// an `IoPageTable` cap whose base pointer is `id` (seL4 cap_io_page_table_cap
/// basePtr); the object is the page itself (no registry lookup).
pub fn iopt_pa(id: u64) -> Option<u64> {
    if id == 0 { None } else { Some(crate::arch::va_to_pa(id)) }
}

pub fn vcpu_read_reg(id: u64, field: u64) -> Option<u64> {
    let h = vcpu_handle(id)?;
    crate::vmm::vcpu_read_reg(h, field as u32)
}
pub fn vcpu_write_reg(id: u64, field: u64, val: u64) -> bool {
    match vcpu_handle(id) { Some(h) => crate::vmm::vcpu_write_reg(h, field as u32, val), None => false }
}
