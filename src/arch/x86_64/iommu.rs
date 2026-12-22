//! DMA isolation — kernel-managed I/O page tables (seL4/NOVA DMA-object shape).
//!
//! A ring-3 driver gets a `Device` capability plus an `Iommu` capability (a DMA
//! domain). The kernel owns the 4-level I/O page table (VT-d second-level
//! layout: PML4 -> PDPT -> PD -> PT, same entry format as EPT) and exposes
//! map/unmap/translate on the Iommu capability. A device can only DMA to the
//! HPAs mapped into its domain; the hardware root/context entries that point
//! the IOMMU at this table are programmed by the platform layer (the tables
//! here are the mechanism the hardware consumes).
//!
//! Entry format (Intel VT-d 4-level / EPT-compatible): bit0 R, bit1 W,
//! bit2 X (no-execute is inverted on VT-d but the kernel tracks X as "allowed"
//! and translates on programming), bit7 PS 2 MiB leaf, bits 51:12 HPA.

use crate::pmm;

pub const R: u64 = 1 << 0;
pub const W: u64 = 1 << 1;
pub const X: u64 = 1 << 2;
pub const PS: u64 = 1 << 7;
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const PERM_MASK: u64 = 0x7;

#[inline]
fn idx(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * level)) & 0x1ff) as usize
}

fn alloc_table() -> Option<u64> {
    let f = pmm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
    Some(f)
}

/// Allocate a zeroed 4-level I/O page-table root. Returns its physical address.
pub fn create() -> Option<u64> { alloc_table() }

/// Free the root and every lower table reachable from it.
pub fn destroy(root: u64) {
    if root == 0 { return; }
    free_level(root, 3);
}

fn free_level(table: u64, level: u32) {
    if level > 0 {
        for i in 0..512usize {
            let e = unsafe { core::ptr::read_volatile((table as *mut u64).add(i)) };
            if e & R == 0 || e & PS != 0 { continue; }
            let pa = e & ADDR_MASK;
            if pa != 0 { free_level(pa, level - 1); }
        }
    }
    pmm::free_frame(table);
}

fn ensure_child(table: u64, i: usize) -> Option<u64> {
    let e = unsafe { core::ptr::read_volatile((table as *mut u64).add(i)) };
    if e & R != 0 {
        let pa = e & ADDR_MASK;
        if pa != 0 { return Some(pa); }
    }
    let child = alloc_table()?;
    unsafe { core::ptr::write_volatile((table as *mut u64).add(i), child | R | W | X) };
    Some(child)
}

/// Map IOVA `[iova, iova+size)` -> HPA `[hpa, hpa+size)` with permission bits
/// `perms` (R/W/X). `size` must be 4096 or 0x20_0000 and both addresses must be
/// aligned to it. Refuses to overwrite an existing mapping.
pub fn map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    if root == 0 || (size != 0x1000 && size != 0x20_0000) { return false; }
    if iova & (size - 1) != 0 || hpa & (size - 1) != 0 { return false; }
    let p = (perms & PERM_MASK) | R;
    let i4 = idx(iova, 3);
    let i3 = idx(iova, 2);
    let i2 = idx(iova, 1);
    let i1 = idx(iova, 0);
    let pdpt = match ensure_child(root, i4) { Some(t) => t, None => return false };
    let pd = match ensure_child(pdpt, i3) { Some(t) => t, None => return false };
    if size == 0x20_0000 {
        let e = unsafe { core::ptr::read_volatile((pd as *mut u64).add(i2)) };
        if e & R != 0 { return false; }
        unsafe { core::ptr::write_volatile((pd as *mut u64).add(i2), (hpa & ADDR_MASK) | p | PS) };
        return true;
    }
    let pt = match ensure_child(pd, i2) { Some(t) => t, None => return false };
    let e = unsafe { core::ptr::read_volatile((pt as *mut u64).add(i1)) };
    if e & R != 0 { return false; }
    unsafe { core::ptr::write_volatile((pt as *mut u64).add(i1), (hpa & ADDR_MASK) | p) };
    true
}

/// Remove the mapping covering `iova` (4 KiB or 2 MiB leaf).
pub fn unmap(root: u64, iova: u64) -> bool {
    if root == 0 { return false; }
    let e4 = unsafe { core::ptr::read_volatile((root as *mut u64).add(idx(iova, 3))) };
    if e4 & R == 0 { return false; }
    let pdpt = e4 & ADDR_MASK;
    let e3 = unsafe { core::ptr::read_volatile((pdpt as *mut u64).add(idx(iova, 2))) };
    if e3 & R == 0 { return false; }
    let pd = e3 & ADDR_MASK;
    let i2 = idx(iova, 1);
    let e2 = unsafe { core::ptr::read_volatile((pd as *mut u64).add(i2)) };
    if e2 & R == 0 { return false; }
    if e2 & PS != 0 {
        unsafe { core::ptr::write_volatile((pd as *mut u64).add(i2), 0) };
        return true;
    }
    let pt = e2 & ADDR_MASK;
    let i1 = idx(iova, 0);
    let e1 = unsafe { core::ptr::read_volatile((pt as *mut u64).add(i1)) };
    if e1 & R == 0 { return false; }
    unsafe { core::ptr::write_volatile((pt as *mut u64).add(i1), 0) };
    true
}

/// Walk the I/O page table for `iova`. Returns `(hpa, perms)` for the leaf.
pub fn translate(root: u64, iova: u64) -> Option<(u64, u64)> {
    if root == 0 { return None; }
    let e4 = unsafe { core::ptr::read_volatile((root as *mut u64).add(idx(iova, 3))) };
    if e4 & R == 0 { return None; }
    let pdpt = e4 & ADDR_MASK;
    let e3 = unsafe { core::ptr::read_volatile((pdpt as *mut u64).add(idx(iova, 2))) };
    if e3 & R == 0 { return None; }
    if e3 & PS != 0 {
        let base = e3 & 0x000f_ffff_c000_0000;
        return Some((base | (iova & 0x3fff_ffff), e3 & PERM_MASK));
    }
    let pd = e3 & ADDR_MASK;
    let e2 = unsafe { core::ptr::read_volatile((pd as *mut u64).add(idx(iova, 1))) };
    if e2 & R == 0 { return None; }
    if e2 & PS != 0 {
        let base = e2 & 0x000f_ffff_ffe0_0000;
        return Some((base | (iova & 0x1f_ffff), e2 & PERM_MASK));
    }
    let pt = e2 & ADDR_MASK;
    let e1 = unsafe { core::ptr::read_volatile((pt as *mut u64).add(idx(iova, 0))) };
    if e1 & R == 0 { return None; }
    Some(((e1 & ADDR_MASK) | (iova & 0xfff), e1 & PERM_MASK))
}
