//! riscv64 IOMMU (DMA isolation) — platform IOMMU-style DMA domains.
//!
//! The kernel owns the I/O page tables (the Sv39x4 G-stage format, reused
//! from `stage2`) and exposes map/unmap/translate through the `Iommu`
//! capability. A domain also owns a device context table: one 32-byte context
//! entry per device id (deviceid < 64) with the I/O page-table root PA and a
//! mode word (Sv39x4, VMID 0), matching the seL4/NOVA DMA-domain model.

use crate::extension::riscv64::stage2;

pub const MAX_DOMAINS: usize = 8;

#[derive(Clone, Copy)]
struct Domain {
    g_root: u64,
    ctx_tbl: u64,
    bound: bool,
}
/// DMA domain side table; protected by the BKL (Iommu object invoke path).
static DOMAINS: crate::sync::SyncCell<[Domain; MAX_DOMAINS]> = crate::sync::SyncCell::new([Domain { g_root: 0, ctx_tbl: 0, bound: false }; MAX_DOMAINS]);

fn dom_index(g_root: u64) -> Option<usize> {
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_DOMAINS {
            if d[i].g_root == g_root { return Some(i); }
        }
        None
    }
}

fn ensure_tables(g_root: u64) -> Option<usize> {
    if let Some(i) = dom_index(g_root) { return Some(i); }
    let mut slot = None;
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_DOMAINS {
            if d[i].g_root == 0 { slot = Some(i); break; }
        }
    }
    let i = slot?;
    let f = crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)?;
    unsafe {
        core::ptr::write_bytes(crate::arch::riscv64::paging::pa_to_va(f) as *mut u8, 0, crate::pmm::FRAME_SIZE);
        (*DOMAINS.get())[i] = Domain { g_root, ctx_tbl: f, bound: false };
    }
    Some(i)
}

pub fn create() -> Option<u64> { stage2::create_root() }

pub fn destroy(root: u64) {
    if root == 0 { return; }
    if let Some(i) = dom_index(root) {
        unsafe {
            let d = &mut *DOMAINS.get();
            if d[i].ctx_tbl != 0 { crate::pmm::free_meta_or_frame(d[i].ctx_tbl); }
            d[i] = Domain { g_root: 0, ctx_tbl: 0, bound: false };
        }
    }
    stage2::destroy_root(root);
}

pub fn map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    stage2::map(root, iova, hpa, size, perms)
}
pub fn unmap(root: u64, iova: u64) -> bool { stage2::unmap(root, iova) }
pub fn translate(root: u64, iova: u64) -> Option<(u64, u64)> { stage2::translate(root, iova) }

/// Write the context entry for device id `did` (0..64): G-stage root PA +
/// mode word (Sv39x4, VMID 0).
pub fn attach_device(g_root: u64, did: u16) -> bool {
    if g_root == 0 || did >= 64 { return false; }
    let i = match ensure_tables(g_root) { Some(i) => i, None => return false };
    let ctx_tbl = unsafe { (*DOMAINS.get())[i].ctx_tbl };
    unsafe {
        let ce = (crate::arch::riscv64::paging::pa_to_va(ctx_tbl) as *mut u64).add((did as usize) * 4);
        let w0 = (g_root & 0x0000_ffff_ffff_f000) | 1; // present + root PA
        let w1 = 8u64 << 60; // mode = Sv39x4, VMID 0
        core::ptr::write_volatile(ce, w0);
        core::ptr::write_volatile(ce.add(1), w1);
        core::ptr::write_volatile(ce.add(2), 0);
        core::ptr::write_volatile(ce.add(3), 0);
    }
    true
}

pub fn context_entry(g_root: u64, did: u16) -> Option<(bool, u64, u64)> {
    if did >= 64 { return None; }
    let i = dom_index(g_root)?;
    let ctx_tbl = unsafe { (*DOMAINS.get())[i].ctx_tbl };
    unsafe {
        let ce = (crate::arch::riscv64::paging::pa_to_va(ctx_tbl) as *const u64).add((did as usize) * 4);
        let w0 = core::ptr::read_volatile(ce);
        let w1 = core::ptr::read_volatile(ce.add(1));
        Some((w0 & 1 != 0, w0 & 0x0000_ffff_ffff_f000, (w1 >> 60) & 0xf))
    }
}

/// Program the platform IOMMU at `override_base` when non-zero, else the
/// platform node from the DT/ACPI table.
pub fn platform_attach_at(g_root: u64, override_base: u64) -> bool {
    let i = match dom_index(g_root) { Some(i) => i, None => return false };
    let base = if override_base != 0 { override_base } else { crate::acpi::iommu_base() };
    if base == 0 { return false; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    let ctx_tbl = unsafe { (*DOMAINS.get())[i].ctx_tbl };
    unsafe {
        // Platform IOMMU context-table base register (64-bit, word 0).
        let reg = crate::arch::riscv64::paging::pa_to_va(base) as *mut u64;
        core::ptr::write_volatile(reg, ctx_tbl & 0x0000_ffff_ffff_f000);
        (*DOMAINS.get())[i].bound = true;
    }
    true
}

