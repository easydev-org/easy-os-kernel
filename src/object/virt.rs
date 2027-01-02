//! Object subsystem: virt.
#![allow(dead_code)]

use super::*;

// PageTable objects are self-describing (seL4 object model): the object is
// the table page itself (pptr = page). On x86_64 the capability type
// (PAGE_TABLE=PT, PAGE_DIRECTORY=PD, PDPT) carries the level; on aarch64 /
// riscv64 a PageTable has no fixed level — it is mapped at whatever level
// `lookupPTSlot` selects and unmapped by searching the tree for its pointer
// (seL4 unmapPageTable). No kernel-global PageTable registry.

/// Physical address of a PageTable object's table page (the object itself).
pub fn pagetable_pa(id: u64) -> Option<u64> {
    if id == 0 { None } else { Some(crate::arch::va_to_pa(id)) }
}

/// Level of a PageTable capability on x86_64 (1=PDPT, 2=PD, 3=PT), from the
/// capability type (seL4 cap_get_capType: page_directory_cap / page_table_cap /
/// pdpt_cap). Other architectures return None (level is determined by the
/// lookupPTSlot walk, not by the object).
pub fn pagetable_level_from_cap(cap: &crate::cap::Cap) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        match cap.cap_type() {
            crate::cap::captype::PDPT => Some(1),
            crate::cap::captype::PAGE_DIRECTORY => Some(2),
            crate::cap::captype::PAGE_TABLE => Some(3),
            _ => None,
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = cap; None }
}

/// Object id of a page-table page that `pt_table_at` resolved (seL4
/// lookupPTSlot returns the table pointer directly).
pub fn pagetable_object_at(id: u64, _level: u64) -> Option<u64> {
    if id == 0 { None } else { Some(id) }
}

/// Object id of a page-table page given its physical address.
pub fn pagetable_object_by_pa(pa: u64, _level: u64) -> Option<u64> {
    if pa == 0 { None } else { Some(crate::arch::pa_to_va(pa)) }
}

/// Drop the PageTable object for a table page about to be freed (no-op: no
/// registry to maintain; kept for call sites in the arch free_user_space).
#[inline]
pub fn forget_pagetable_page(_pa: u64) {}

/// True when `pa` is the table page of a live PageTable object carved from an
/// untyped (so a VSpace must not free it to the PMM).
pub fn pagetable_is_untyped_page(pa: u64) -> bool {
    pa != 0 && !crate::pmm::in_kernel_meta(pa)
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
