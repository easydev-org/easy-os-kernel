//! seL4-style PageTable objects (architecture-neutral model).
//!
//! A `PageTable` object is a capability to one page-table page at a level of
//! the VMSA/VMX paging structure (x86 PML4/PDPT/PD/PT; aarch64 L0..L3; riscv64
//! root/L1/L0). It is the seL4 object-model counterpart of the VSpace: instead
//! of the kernel allocating every lower table implicitly, ring 3 can create
//! PageTable objects (retyped from Untyped), map/unmap them at a parent
//! PageTable/VSpace slot, and query their level. The kernel still builds
//! intermediate tables on demand for VSpace_Map (the existing convenience
//! path); PageTable objects are the explicit mechanism for a VMM that wants
//! to own the paging structure itself (e.g. to share a lower table between
//! two VSpaces).
//!
//! Each PageTable object owns one zeroed frame (allocated from the kernel
//! metadata pool / PMM). Its capability methods:
//!   PT_M_LEVEL(10)   -> 0=PML4/root, 1=PDPT, 2=PD, 3=PT
//!   PT_M_PHYS(11)    -> physical address of the table page
//!   PT_M_MAP(12)     -> (vaddr, leaf_index, child_pt_cap_slot, perms):
//!                       install child table's physical address into this
//!                       table at the slot for `vaddr` (requires WRITE on both)
//!   PT_M_UNMAP(13)   -> (vaddr): clear the slot for `vaddr`
//!   PT_M_ENTRY(14)   -> (vaddr): raw 64-bit entry at the slot for `vaddr`
//!   PT_M_INSTALL(15) -> (vaddr, child_pt_cap_slot): install a leaf (4 KiB)
//!                       mapping: child table's physical page | PRESENT |
//!                       WRITE | USER (permissions from cap rights)
//!
//! The entry format is architecture-neutral: bit0 present, bit1 write,
//! bit2 user, bit63 NX (x86-style, matching the x86 PTE bits used by the
//! generic core; aarch64/riscv64 map via their own map_page paths, so the
//! PageTable object's raw entries are the canonical x86-form table).

use crate::cap::ObjKind;
use crate::pmm;

/// Page-table levels (0 = top/root, 3 = leaf PT).
pub const LEVEL_ROOT: u64 = 0;
pub const LEVEL_PDPT: u64 = 1;
pub const LEVEL_PD: u64 = 2;
pub const LEVEL_PT: u64 = 3;

pub const ENTRY_PRESENT: u64 = 1 << 0;
pub const ENTRY_WRITE: u64 = 1 << 1;
pub const ENTRY_USER: u64 = 1 << 2;
pub const ENTRY_NX: u64 = 1 << 63;
const ENTRY_ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

/// Index of the slot in a table at `level` for `vaddr`.
#[inline]
pub fn slot_index(level: u64, vaddr: u64) -> Option<usize> {
    let shift = match level {
        0 => 39u64,
        1 => 30,
        2 => 21,
        3 => 12,
        _ => return None,
    };
    Some(((vaddr >> shift) & 0x1ff) as usize)
}

/// Read the raw 64-bit entry at `(table_pa, slot)`.
pub fn read_entry(table_pa: u64, slot: usize) -> u64 {
    unsafe { core::ptr::read_volatile((table_pa as *const u64).add(slot)) }
}

/// Write the raw 64-bit entry at `(table_pa, slot)`.
pub fn write_entry(table_pa: u64, slot: usize, val: u64) {
    unsafe { core::ptr::write_volatile((table_pa as *mut u64).add(slot), val) }
}

/// Build a non-leaf entry pointing at `child_pa` (present|write, no user bit
/// — hardware requires U at every level only when the leaf is user; callers
/// that need user access set ENTRY_USER via `perms`).
pub fn table_entry(child_pa: u64, perms: u64) -> u64 {
    (child_pa & ENTRY_ADDR_MASK) | ENTRY_PRESENT | ENTRY_WRITE | (perms & (ENTRY_USER | ENTRY_NX))
}

/// Build a leaf entry pointing at `page_pa` with permissions.
pub fn leaf_entry(page_pa: u64, perms: u64) -> u64 {
    let mut e = (page_pa & ENTRY_ADDR_MASK) | ENTRY_PRESENT;
    if perms & ENTRY_WRITE != 0 { e |= ENTRY_WRITE; }
    if perms & ENTRY_USER != 0 { e |= ENTRY_USER; }
    if perms & ENTRY_NX != 0 { e |= ENTRY_NX; }
    e
}

/// Check a capability's `ObjKind` is a PageTable; returns its object id.
pub fn pt_id_of(kind: ObjKind) -> Option<u64> {
    match kind {
        ObjKind::PageTable(id) => Some(id),
        _ => None,
    }
}

/// Allocate a zeroed table frame for a PageTable object.
pub fn alloc_table_frame() -> Option<u64> {
    let f = pmm::alloc_meta_frame().or_else(pmm::alloc_frame)?;
    unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
    Some(f)
}
