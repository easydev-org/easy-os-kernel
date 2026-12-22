//! ARM SMMUv3-style DMA isolation (seL4/NOVA DMA-domain shape).
//!
//! The kernel owns the I/O page tables (the same VMSAv8-64 4-level 4 KiB
//! format as stage-2 translation, so `stage2` is reused for map/unmap/
//! translate) and exposes map/unmap/translate through the `Iommu` capability.
//! A domain also owns a Stream Table Entry (STE) per StreamID (device):
//!   STE word 0: config S2 (bits 3:1 = 0b101? -> S2 translation), S2TTB
//!               (bits 51:12 = I/O page-table root PA), S2 (bit 0 = 1).
//!   STE word 1: S2VMID (bits 31:0), S2AA64 (bit 62 = stage-2 64-bit format).
//! The kernel validates and writes the STE; ring 3 never touches the SMMU
//! registers. Hardware programming (SMMU_BASE + SMMU_CR0/STRTAB_BASE) is the
//! platform layer's job and is a no-op on QEMU virt without an emulated SMMU.

use crate::arch::aarch64::stage2;

pub const MAX_DOMAINS: usize = 8;

#[derive(Clone, Copy)]
struct Domain {
    s2_root: u64,
    ste_tbl: u64,
    bound: bool,
}
static mut DOMAINS: [Domain; MAX_DOMAINS] = [Domain { s2_root: 0, ste_tbl: 0, bound: false }; MAX_DOMAINS];

fn dom_index(s2_root: u64) -> Option<usize> {
    unsafe {
        for i in 0..MAX_DOMAINS {
            if DOMAINS[i].s2_root == s2_root { return Some(i); }
        }
        None
    }
}

fn ensure_tables(s2_root: u64) -> Option<usize> {
    if let Some(i) = dom_index(s2_root) { return Some(i); }
    let mut slot = None;
    unsafe {
        for i in 0..MAX_DOMAINS {
            if DOMAINS[i].s2_root == 0 { slot = Some(i); break; }
        }
    }
    let i = slot?;
    let f = crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)?;
    unsafe {
        core::ptr::write_bytes(f as *mut u8, 0, crate::pmm::FRAME_SIZE);
        DOMAINS[i] = Domain { s2_root, ste_tbl: f, bound: false };
    }
    Some(i)
}

/// Allocate a zeroed I/O page-table root (reuses the stage-2 table format).
pub fn create() -> Option<u64> { stage2::create_root() }

pub fn destroy(root: u64) {
    if root == 0 { return; }
    if let Some(i) = dom_index(root) {
        unsafe {
            if DOMAINS[i].ste_tbl != 0 { crate::pmm::free_meta_or_frame(DOMAINS[i].ste_tbl); }
            DOMAINS[i] = Domain { s2_root: 0, ste_tbl: 0, bound: false };
        }
    }
    stage2::destroy_root(root);
}

pub fn map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    stage2::map(root, iova, hpa, size, perms)
}
pub fn unmap(root: u64, iova: u64) -> bool { stage2::unmap(root, iova) }
pub fn translate(root: u64, iova: u64) -> Option<(u64, u64)> { stage2::translate(root, iova) }

/// Write the STE for StreamID `sid` (the STE table has 64 x 32-byte entries =
/// 2 KiB, so sid < 64): S2 translation with the domain's I/O root, 64-bit
/// stage-2 format, VMID 0.
pub fn attach_device(s2_root: u64, sid: u16) -> bool {
    if s2_root == 0 || sid >= 64 { return false; }
    let i = match ensure_tables(s2_root) { Some(i) => i, None => return false };
    let ste_tbl = unsafe { DOMAINS[i].ste_tbl };
    unsafe {
        let ste = (ste_tbl as *mut u64).add((sid as usize) * 4);
        // Word 0: S2 (bit 0) | S2TTB at bits 51:12.
        let w0 = (s2_root & 0x0000_ffff_ffff_f000) | 1;
        // Word 1: S2AA64 (bit 62) | S2VMID (bits 31:0) = 0.
        let w1 = 1u64 << 62;
        core::ptr::write_volatile(ste, w0);
        core::ptr::write_volatile(ste.add(1), w1);
        core::ptr::write_volatile(ste.add(2), 0);
        core::ptr::write_volatile(ste.add(3), 0);
    }
    true
}

/// Read back the STE for `sid`: returns (present, S2TTB, S2AA64) or None.
pub fn context_entry(s2_root: u64, sid: u16) -> Option<(bool, u64, u64)> {
    if sid >= 64 { return None; }
    let i = dom_index(s2_root)?;
    let ste_tbl = unsafe { DOMAINS[i].ste_tbl };
    unsafe {
        let ste = (ste_tbl as *const u64).add((sid as usize) * 4);
        let w0 = core::ptr::read_volatile(ste);
        let w1 = core::ptr::read_volatile(ste.add(1));
        Some((w0 & 1 != 0, w0 & 0x0000_ffff_ffff_f000, (w1 >> 62) & 1))
    }
}

/// Program the platform SMMUv3 with this domain's stream table: map the SMMU
/// registers (identity, from the device-tree node `arm,smmu-v3`), disable
/// translation (SMMU_CR0 = 0), write STRTAB_BASE (the STE table PA, 64-byte
/// aligned, linear format) and STRTAB_BASE_CFG (log2 size = 6 for 64 entries),
/// then enable translation (SMMU_CR0 = 1 | 0x10 CMDQ/EVTQ enable bits).
/// Returns false when no SMMU node is described (QEMU virt without
/// `-device arm-smmuv3`), so only the software STE tables are built there.
pub fn platform_attach(s2_root: u64) -> bool { platform_attach_at(s2_root, 0) }

/// Program the SMMUv3 at `override_base` when non-zero, else the platform
/// node from the DT/ACPI IORT. `override_base` lets platforms without an SMMU
/// node (and ktest on a scratch page) exercise the register programming path.
pub fn platform_attach_at(s2_root: u64, override_base: u64) -> bool {
    let i = match dom_index(s2_root) { Some(i) => i, None => return false };
    let base = if override_base != 0 { override_base } else { crate::acpi::iommu_base() };
    if base == 0 { return false; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    let ste_tbl = unsafe { DOMAINS[i].ste_tbl };
    unsafe {
        // SMMUv3 register offsets (ARM IHI 0070): CR0=0x0, STRTAB_BASE=0x80,
        // STRTAB_BASE_CFG=0x88.
        let cr0 = (base + 0x00) as *mut u32;
        let strtab = (base + 0x80) as *mut u64;
        let cfg = (base + 0x88) as *mut u32;
        core::ptr::write_volatile(cr0, 0); // disable while programming
        core::ptr::write_volatile(strtab, ste_tbl & 0x0000_ffff_ffff_ffc0);
        // CFG: LOG2SIZE (bits 5:0) = 6 (64 entries), FMT (bit 6) = 0 (linear).
        core::ptr::write_volatile(cfg, 6);
        core::ptr::write_volatile(cr0, 1u32 | (1u32 << 4) | (1u32 << 16)); // SMMUEN + EVENTQEN + CMDQEN
        DOMAINS[i].bound = true;
    }
    true
}

pub fn unit_bound(s2_root: u64) -> Option<u64> {
    let i = dom_index(s2_root)?;
    unsafe { if DOMAINS[i].bound { Some(0) } else { None } }
}
