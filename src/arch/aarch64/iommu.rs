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

/// Boot-time SMMU domain root (the master IOSpace backing page), stored so
/// the root task can receive the IOSpace cap (seL4 master_iospace_cap).
static BOOT_ROOT: crate::sync::SyncCell<u64> = crate::sync::SyncCell::new(0);
pub fn install_boot_root(root: u64) { unsafe { *BOOT_ROOT.get() = root; } }
pub fn boot_root() -> u64 { unsafe { *BOOT_ROOT.get() } }

#[derive(Clone, Copy)]
struct Domain {
    s2_root: u64,
    ste_tbl: u64,
    bound: bool,
}
/// DMA domain side table; protected by the BKL (Iommu object invoke path).
static DOMAINS: crate::sync::SyncCell<[Domain; MAX_DOMAINS]> = crate::sync::SyncCell::new([Domain { s2_root: 0, ste_tbl: 0, bound: false }; MAX_DOMAINS]);

fn dom_index(s2_root: u64) -> Option<usize> {
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_DOMAINS {
            if d[i].s2_root == s2_root { return Some(i); }
        }
        None
    }
}

fn ensure_tables(s2_root: u64) -> Option<usize> {
    if let Some(i) = dom_index(s2_root) { return Some(i); }
    let mut slot = None;
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_DOMAINS {
            if d[i].s2_root == 0 { slot = Some(i); break; }
        }
    }
    let i = slot?;
    let f = crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)?;
    unsafe {
        core::ptr::write_bytes(f as *mut u8, 0, crate::pmm::FRAME_SIZE);
        (*DOMAINS.get())[i] = Domain { s2_root, ste_tbl: f, bound: false };
    }
    Some(i)
}

/// Allocate a zeroed I/O page-table root (reuses the stage-2 table format).
pub fn create() -> Option<u64> { stage2::create_root() }

pub fn destroy(root: u64) {
    if root == 0 { return; }
    if let Some(i) = dom_index(root) {
        unsafe {
            let d = &mut *DOMAINS.get();
            if d[i].ste_tbl != 0 { crate::pmm::free_meta_or_frame(d[i].ste_tbl); }
            d[i] = Domain { s2_root: 0, ste_tbl: 0, bound: false };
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
    let ste_tbl = unsafe { (*DOMAINS.get())[i].ste_tbl };
    unsafe {
        let ste = (ste_tbl as *mut u64).add((sid as usize) * 4);
        // ARM SMMUv3 STE layout (IHI 0070 table 5-54, Linux arm-smmu-v3.h):
        //   word 0: V(bit0) | CFG[3:1] = 6 (S2 translation) | S1FMT[5:4] = 0
        //   word 1: S1DSS[1:0] = 0 (terminate; no stage-1) | SHCFG incoming
        //   word 2: S2VMID[15:0] | VTCR[50:32] (S2T0SZ/S2SL0/S2IR0/S2OR0/
        //           S2SH0/S2TG/S2PS) | S2AA64(bit51) | S2R(bit58)
        //   word 3: S2TTB[51:4] (stage-2 root table PA)
        // Stage-2 4 KiB, 4-level (SL0=1 => start at level 1? ARM S2SL0=1
        // means the first level is level 1 for a 4 KiB granule); T0SZ = 64-48
        // = 16 (48-bit IPA), TG = 0 (4 KiB), PS = 2 (40-bit PA), SH = 3,
        // IRGN/ORGN = 1 (WB RA/WA). This matches the Linux arm_smmu_make_s2_
        // domain_ste() fields.
        // Stage-2 VTCR fields inside STE word 2 [50:32]: S2T0SZ[5:0],
        // S2SL0[7:6], S2IR0[9:8], S2OR0[11:10], S2SH0[13:12], S2TG[15:14],
        // S2PS[18:16]. 4 KiB granule, 48-bit IPA (T0SZ=16 -> 4 levels from
        // L0), S2SL0 = 2 encodes "start at level 0" for the 4 KiB granule
        // (Linux io-pgtable-arm.c: vtcr->sl = ~(start_level+1) & 3), WB
        // cacheable (IR0=OR0=1), inner-shareable (SH0=3), 40-bit PA (PS=2).
        // This matches `stage2::map`'s L0..L3 walk with (va >> 39) & 0x1ff.
        let vtcr: u64 = 16u64            // S2T0SZ = 16 (48-bit IPA)
            | (2u64 << 6)                // S2SL0 = 2 -> start at level 0
            | (1u64 << 8)                // S2IR0 = WB
            | (1u64 << 10)               // S2OR0 = WB
            | (3u64 << 12)               // S2SH0 = ISH
            | (0u64 << 14)               // S2TG = 4 KiB
            | (2u64 << 16);              // S2PS = 40-bit
        let w0: u64 = 1u64 | (6u64 << 1);
        let w1: u64 = 0; // S1DSS terminate, default attrs
        let w2: u64 = (vtcr << 32) | (1u64 << 51) | (1u64 << 58);
        let w3: u64 = s2_root & 0x000f_ffff_ffff_fff0;
        core::ptr::write_volatile(ste, w0);
        core::ptr::write_volatile(ste.add(1), w1);
        core::ptr::write_volatile(ste.add(2), w2);
        core::ptr::write_volatile(ste.add(3), w3);
    }
    true
}

/// Read back the STE for `sid`: returns (present, S2TTB, S2AA64) or None.
pub fn context_entry(s2_root: u64, sid: u16) -> Option<(bool, u64, u64)> {
    if sid >= 64 { return None; }
    let i = dom_index(s2_root)?;
    let ste_tbl = unsafe { (*DOMAINS.get())[i].ste_tbl };
    unsafe {
        let ste = (ste_tbl as *const u64).add((sid as usize) * 4);
        let w0 = core::ptr::read_volatile(ste);
        let w2 = core::ptr::read_volatile(ste.add(2));
        let w3 = core::ptr::read_volatile(ste.add(3));
        let present = w0 & 1 != 0 && (w0 >> 1) & 7 == 6;
        let s2ttb = w3 & 0x000f_ffff_ffff_fff0;
        let s2aa64 = (w2 >> 51) & 1;
        Some((present, s2ttb, s2aa64))
    }
}

/// SMMUv3 register offsets (ARM IHI 0070 / Linux arm-smmu-v3.h).
const SMMU_CR0: u64 = 0x20;
const SMMU_CR0ACK: u64 = 0x24;
const SMMU_STRTAB_BASE: u64 = 0x80;
const SMMU_STRTAB_BASE_CFG: u64 = 0x88;
const SMMU_CR0_SMMUEN: u32 = 1 << 0;
const SMMU_CR0_EVTQEN: u32 = 1 << 2;
const SMMU_CR0_CMDQEN: u32 = 1 << 3;
/// STRTAB_BASE_CFG: FMT[17:16] = 0 (linear), LOG2SIZE[5:0].
const STRTAB_CFG_LINEAR: u32 = 0;
/// Linear stream table covers `1 << LOG2SIZE` STEs; each STE is 32 bytes
/// (4 dwords), so a 4 KiB page holds 128 STEs (LOG2SIZE = 7). The domain STE
/// table is one 4 KiB page: 64 entries are enough for the sid < 64 API.
const STRTAB_ENTRIES: u64 = 64;
const STRTAB_LOG2SIZE: u32 = 6;

/// Program the SMMUv3 common registers at `base` with the domain's STE table
/// and enable the SMMU. Returns false when the SMMU does not acknowledge the
/// enable (CR0ACK != CR0), i.e. no usable SMMU at this address.
///
/// The register map matches the ARM SMMUv3 architecture and the QEMU
/// `arm-smmuv3` model (Linux `arm-smmu-v3.c` arm_smmu_device_reset):
///   CR0 = 0 (disable), STRTAB_BASE = STE table PA, STRTAB_BASE_CFG =
///   linear | LOG2SIZE, CR0 = SMMUEN, then poll CR0ACK until it equals CR0.
/// The QUEUEEN bits (EVTQ/CMDQ) are intentionally NOT set: event and command
/// queues are not allocated yet (fault reporting/queue drain is a follow-up);
/// enabling them without queue bases would make the model report queue errors.
fn program_smmu(base: u64, ste_tbl: u64) -> bool {
    if base == 0 || ste_tbl == 0 { return false; }
    unsafe {
        let cr0 = (base + SMMU_CR0) as *mut u32;
        let cr0ack = (base + SMMU_CR0ACK) as *const u32;
        let strtab = (base + SMMU_STRTAB_BASE) as *mut u64;
        let cfg = (base + SMMU_STRTAB_BASE_CFG) as *mut u32;
        core::ptr::write_volatile(cr0, 0);
        // STRTAB_BASE_ADDR_MASK = bits 51:6; STE table is 4 KiB aligned.
        core::ptr::write_volatile(strtab, ste_tbl & 0x000f_ffff_ffff_ffc0);
        core::ptr::write_volatile(cfg, STRTAB_CFG_LINEAR | STRTAB_LOG2SIZE);
        let want = SMMU_CR0_SMMUEN;
        core::ptr::write_volatile(cr0, want);
        // CR0ACK reflects CR0 after the model/device updates.
        let mut spins = 0u32;
        while spins < 100_000 {
            if core::ptr::read_volatile(cr0ack) & SMMU_CR0_SMMUEN != 0 { return true; }
            spins += 1;
        }
        false
    }
}

/// Program the SMMUv3 at `override_base` when non-zero, else the platform
/// node from the DT/ACPI IORT. `override_base` lets platforms without an SMMU
/// node (and ktest on a scratch page) exercise the register programming path.
pub fn platform_attach_at(s2_root: u64, override_base: u64) -> bool {
    let i = match dom_index(s2_root) { Some(i) => i, None => return false };
    let base = if override_base != 0 { override_base } else { crate::acpi::iommu_base() };
    if base == 0 { return false; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 {
        // The SMMU register frame (0x9050000..0x9070000, 0x20000) and the STE
        // table (RAM) must be mapped in the kernel's current address space;
        // both are identity-mapped by the boot mapping, but map the register
        // pages explicitly when a platform maps only RAM.
        crate::paging::map_mmio(cr3, base);
        crate::paging::map_mmio(cr3, base + 0x1000);
    }
    let ste_tbl = unsafe { (*DOMAINS.get())[i].ste_tbl };
    if !program_smmu(base, ste_tbl) { return false; }
    unsafe { (*DOMAINS.get())[i].bound = true; }
    true
}

/// Read back the SMMUv3 common registers at `base`: (id, cr0, cr0ack,
/// strtab_base, strtab_cfg). Returns None when the page is not readable.
/// Used by ktest to prove the programming reached the emulated SMMU.
pub fn smmu_regs(base: u64) -> Option<(u32, u32, u32, u64, u32)> {
    if base == 0 { return None; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 {
        crate::paging::map_mmio(cr3, base);
        crate::paging::map_mmio(cr3, base + 0x1000);
    }
    unsafe {
        let id = core::ptr::read_volatile((base + 0x04) as *const u32);
        let cr0 = core::ptr::read_volatile((base + SMMU_CR0) as *const u32);
        let cr0ack = core::ptr::read_volatile((base + SMMU_CR0ACK) as *const u32);
        let strtab = core::ptr::read_volatile((base + SMMU_STRTAB_BASE) as *const u64);
        let cfg = core::ptr::read_volatile((base + SMMU_STRTAB_BASE_CFG) as *const u32);
        Some((id, cr0, cr0ack, strtab, cfg))
    }
}

/// True when a fault is pending in the SMMU GERROR register (fault reporting
/// path): GERROR at 0x60, bit 0 = CMDQ_ERR, bits [8:0] error mask. Returns
/// the raw (GERROR, GERRORN) values.
pub fn smmu_gerror(base: u64) -> Option<(u32, u32)> {
    if base == 0 { return None; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    unsafe {
        Some((core::ptr::read_volatile((base + 0x60) as *const u32),
              core::ptr::read_volatile((base + 0x64) as *const u32)))
    }
}

/// Clear the SMMU GERROR sticky bits (write back GERRORN masked to the
/// pending GERROR bits: W1C on GERRORN). Returns true if anything was cleared.
pub fn smmu_clear_gerror(base: u64) -> bool {
    if base == 0 { return false; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    unsafe {
        let g = core::ptr::read_volatile((base + 0x60) as *const u32) & 0x1fd;
        let gn = core::ptr::read_volatile((base + 0x64) as *const u32);
        let pend = g & !gn;
        if pend == 0 { return false; }
        core::ptr::write_volatile((base + 0x64) as *mut u32, gn | pend);
        core::ptr::read_volatile((base + 0x60) as *const u32) & 0x1fd == 0
    }
}

/// SMMUv3 STE validity check via the architectural STE word-0 fields:
/// present (bit0=1), config = S2_TRANS (bits 3:1 = 6), S2TTB (bits 51:12).
/// (The kernel writes S2 translation STEs; the exact bit layout follows the
/// ARM SMMUv3 spec / Linux arm-smmu-v3.h STRTAB_STE_0_*.)
pub fn ste_parse(w0: u64, w1: u64) -> (bool, u32, u64, u64) {
    ((w0 & 1 != 0), ((w0 >> 1) & 7) as u32, w0 & 0x0000_ffff_ffff_f000, w1)
}

