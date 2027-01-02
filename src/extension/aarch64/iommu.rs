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

use crate::extension::aarch64::stage2;

pub const MAX_DOMAINS: usize = 8;

/// Boot-time SMMU domain root (the master IOSpace backing page), stored so
/// the root task can receive the IOSpace cap (seL4 master_iospace_cap).
static BOOT_ROOT: crate::sync::SyncCell<u64> = crate::sync::SyncCell::new(0);
pub fn install_boot_root(root: u64) { unsafe { *BOOT_ROOT.get() = root; } }
pub fn boot_root() -> u64 { unsafe { *BOOT_ROOT.get() } }

#[derive(Clone, Copy)]
struct Domain {
    s2_root: u64,
    /// VMID assigned to this domain (1..=MAX_DOMAINS; 0 = unassigned).
    vmid: u16,
    bound: bool,
}
/// DMA domain side table; protected by the BKL (Iommu object invoke path).
static DOMAINS: crate::sync::SyncCell<[Domain; MAX_DOMAINS]> = crate::sync::SyncCell::new([Domain { s2_root: 0, vmid: 0, bound: false }; MAX_DOMAINS]);
/// One global linear stream table (64 STEs x 32 B = 2 KiB) shared by all
/// domains: each SID is owned by at most one domain, and its STE carries that
/// domain's stage-2 root + VMID (seL4 SMMU model: one stream table, per-SID
/// context). Allocated on first attach.
static STREAM_TABLE: crate::sync::SyncCell<u64> = crate::sync::SyncCell::new(0);
const STREAM_ENTRIES: u16 = 64;
const STREAM_LOG2SIZE: u32 = 6; // 64 entries, linear format

fn dom_index(s2_root: u64) -> Option<usize> {
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_DOMAINS {
            if d[i].s2_root == s2_root { return Some(i); }
        }
        None
    }
}

fn stream_table() -> Option<u64> {
    unsafe {
        let cur = *STREAM_TABLE.get();
        if cur != 0 { return Some(cur); }
        let f = crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)?;
        core::ptr::write_bytes(crate::arch::aarch64::paging::pa_to_va(f) as *mut u8, 0, crate::pmm::FRAME_SIZE);
        *STREAM_TABLE.get() = f;
        Some(f)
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
    let _ = stream_table()?;
    // VMID 1..=MAX_DOMAINS (0 is reserved for "no domain"/bypass).
    let vmid = (i as u16) + 1;
    unsafe { (*DOMAINS.get())[i] = Domain { s2_root, vmid, bound: false }; }
    Some(i)
}

/// Allocate a zeroed I/O page-table root (reuses the stage-2 table format).
pub fn create() -> Option<u64> { stage2::create_root() }

pub fn destroy(root: u64) {
    if root == 0 { return; }
    if let Some(i) = dom_index(root) {
        unsafe {
            let d = &mut *DOMAINS.get();
            d[i] = Domain { s2_root: 0, vmid: 0, bound: false };
        }
    }
    stage2::destroy_root(root);
}

pub fn map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    let ok = stage2::map(root, iova, hpa, size, perms);
    if ok {
        // Invalidate the device-side (SMMU) IOTLB for the new mapping so a
        // device cannot keep using a stale translation.
        let vmid = dom_index(root).map(|i| unsafe { (*DOMAINS.get())[i].vmid }).unwrap_or(0);
        let base = crate::acpi::iommu_base();
        if vmid != 0 && base != 0 { let _ = invalidate_iotlb(base, vmid, iova); }
    }
    ok
}
pub fn unmap(root: u64, iova: u64) -> bool {
    let ok = stage2::unmap(root, iova);
    if ok {
        // Revoking a DMA mapping must also drop the SMMU's cached translation
        // (otherwise the device could still DMA to the old HPA).
        let vmid = dom_index(root).map(|i| unsafe { (*DOMAINS.get())[i].vmid }).unwrap_or(0);
        let base = crate::acpi::iommu_base();
        if vmid != 0 && base != 0 { let _ = invalidate_iotlb(base, vmid, iova); }
    }
    ok
}
pub fn translate(root: u64, iova: u64) -> Option<(u64, u64)> { stage2::translate(root, iova) }

/// Write the STE for StreamID `sid` (the STE table has 64 x 32-byte entries =
/// 2 KiB, so sid < 64): S2 translation with the domain's I/O root, 64-bit
/// stage-2 format, VMID 0.
pub fn attach_device(s2_root: u64, sid: u16) -> bool {
    if s2_root == 0 || sid >= STREAM_ENTRIES { return false; }
    let i = match ensure_tables(s2_root) { Some(i) => i, None => return false };
    let ste_tbl = match stream_table() { Some(t) => t, None => return false };
    let vmid = unsafe { (*DOMAINS.get())[i].vmid };
    unsafe {
        let ste = (crate::arch::aarch64::paging::pa_to_va(ste_tbl) as *mut u64).add((sid as usize) * 4);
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
        let w2: u64 = (vtcr << 32) | (1u64 << 51) | (1u64 << 58) | ((vmid as u64) & 0xffff);
        let w3: u64 = s2_root & 0x000f_ffff_ffff_fff0;
        core::ptr::write_volatile(ste, w0);
        core::ptr::write_volatile(ste.add(1), w1);
        core::ptr::write_volatile(ste.add(2), w2);
        core::ptr::write_volatile(ste.add(3), w3);
    }
    // Make the new STE visible to the SMMU: CFGI_STE(sid) then CMD_SYNC.
    // (No-op when no SMMU was programmed yet; the boot path programs the SMMU
    // after the first STE is written and the next attach flushes it.)
    let base = crate::acpi::iommu_base();
    if base != 0 {
        let _ = cmdq_issue(base, &[cmd_cfgi_ste(sid as u32), cmd_sync()]);
    }
    true
}

/// Read back the STE for `sid`: returns (present, S2TTB, S2AA64) or None.
pub fn context_entry(s2_root: u64, sid: u16) -> Option<(bool, u64, u64)> {
    if sid >= STREAM_ENTRIES { return None; }
    let _i = dom_index(s2_root)?;
    let ste_tbl = stream_table()?;
    unsafe {
        let ste = (crate::arch::aarch64::paging::pa_to_va(ste_tbl) as *const u64).add((sid as usize) * 4);
        let w0 = core::ptr::read_volatile(ste);
        let w2 = core::ptr::read_volatile(ste.add(2));
        let w3 = core::ptr::read_volatile(ste.add(3));
        let present = w0 & 1 != 0 && (w0 >> 1) & 7 == 6;
        let s2ttb = w3 & 0x000f_ffff_ffff_fff0;
        let s2aa64 = (w2 >> 51) & 1;
        let _ = w2;
        Some((present, s2ttb, s2aa64))
    }
}

// ---- SMMUv3 command/event queues (CMD_CFGI_STE / CMD_TLBI_S2_IPA / EVTQ) ----

/// CMDQ entry is 16 bytes (2 dwords); EVTQ entry is 32 bytes (4 dwords).
const CMDQ_ENT_DWORDS: usize = 2;
const EVTQ_ENT_DWORDS: usize = 4;
/// One-page queues: 4 KiB / 16 B = 256 CMDQ entries (LOG2SIZE=8) and
/// 4 KiB / 32 B = 128 EVTQ entries (LOG2SIZE=7).
const CMDQ_LOG2SIZE: u32 = 8;
const EVTQ_LOG2SIZE: u32 = 7;
const Q_BASE_RWA: u64 = 1 << 62;

static CMDQ_BASE: crate::sync::SyncCell<u64> = crate::sync::SyncCell::new(0);
static EVTQ_BASE: crate::sync::SyncCell<u64> = crate::sync::SyncCell::new(0);

fn alloc_queue() -> Option<u64> {
    let f = crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)?;
    unsafe { core::ptr::write_bytes(crate::arch::aarch64::paging::pa_to_va(f) as *mut u8, 0, crate::pmm::FRAME_SIZE) };
    Some(f)
}

/// Queue BASE word: RWA(bit62) | PA[51:5] | LOG2SIZE[4:0].
fn q_base(pa: u64, log2size: u32) -> u64 {
    Q_BASE_RWA | (pa & 0x000f_ffff_ffff_ffe0) | (log2size as u64 & 0x1f)
}

/// Allocate the command queue (and event queue if not yet allocated) and
/// return their bases. Idempotent.
fn ensure_queues() -> Option<(u64, u64)> {
    unsafe {
        let mut c = *CMDQ_BASE.get();
        if c == 0 { c = alloc_queue()?; *CMDQ_BASE.get() = c; }
        let mut e = *EVTQ_BASE.get();
        if e == 0 { e = alloc_queue()?; *EVTQ_BASE.get() = e; }
        Some((c, e))
    }
}

/// CMD_SYNC (0x46): completion of all prior commands. CS=0 (no MSI), MSH=ISH,
/// MSIATTR=OIWB, MSIADDR=0 (no completion MSI; we poll CMDQ_CONS).
fn cmd_sync() -> [u64; 2] {
    let op = 0x46u64;
    let cs = 0u64; // no IRQ/MSI completion
    let msh = 3u64; // ISH
    let msiattr = 0xfu64; // OIWB
    [op | (cs << 12) | (msh << 22) | (msiattr << 24), 0]
}
/// CMD_CFGI_STE (0x3): invalidate the SMMU's cached STE for `sid`.
fn cmd_cfgi_ste(sid: u32) -> [u64; 2] {
    let op = 0x3u64;
    [op | ((sid as u64 & 0xffff_ffff) << 32), 0]
}
/// CMD_TLBI_S2_IPA (0x2a): invalidate stage-2 IOTLB for `vmid` at `ipa`
/// (page granular). data[0]: opcode | VMID[47:32]; data[1]: IPA[51:12] | TG=0
/// (4 KiB) | TTL=0 | LEAF=1.
fn cmd_tlbi_s2_ipa(vmid: u16, ipa: u64) -> [u64; 2] {
    let op = 0x2au64;
    let w0 = op | ((vmid as u64 & 0xffff) << 32);
    let w1 = (ipa & 0x000f_ffff_ffff_f000) | 1u64;
    [w0, w1]
}
/// CMD_TLBI_S12_VMALL (0x28): invalidate all stage-1+2 for `vmid`.
fn cmd_tlbi_s12_vmall(vmid: u16) -> [u64; 2] {
    let op = 0x28u64;
    [op | ((vmid as u64 & 0xffff) << 32), 0]
}

/// Submit `cmds` to the SMMU command queue at `base` followed by CMD_SYNC and
/// wait for CMDQ_CONS to reach the produced index (polling, no MSI). Returns
/// false if the SMMU never consumes the commands (timeout) or the queue was
/// not programmed.
fn cmdq_issue(base: u64, cmds: &[[u64; 2]]) -> bool {
    let (cq, _) = match ensure_queues() { Some(q) => q, None => return false };
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    unsafe {
        let prod_reg = crate::arch::aarch64::paging::pa_to_va(base + 0x98) as *mut u32;
        let cons_reg = crate::arch::aarch64::paging::pa_to_va(base + 0x9c) as *const u32;
        let mut prod = core::ptr::read_volatile(prod_reg);
        let cons = core::ptr::read_volatile(cons_reg);
        if prod & 0x8000_0000 != 0 { prod &= 0x7fff_ffff; }
        let cons = if cons & 0x8000_0000 != 0 { cons & 0x7fff_ffff } else { cons };
        let _ = cons;
        let q_entries = 1u32 << CMDQ_LOG2SIZE;
        let q_mask = q_entries - 1;
        let p = prod & q_mask;
        // Write the commands + CMD_SYNC (2 entries for the sync cmd? sync is
        // one 16-byte entry like any other command).
        let mut n = 0u32;
        let total = cmds.len() as u32 + 1;
        for c in cmds.iter() {
            let slot = ((p + n) & q_mask) as usize;
            let dst = (crate::arch::aarch64::paging::pa_to_va(cq) as *mut u64).add(slot * CMDQ_ENT_DWORDS);
            core::ptr::write_volatile(dst, c[0]);
            core::ptr::write_volatile(dst.add(1), c[1]);
            n += 1;
        }
        let sync = cmd_sync();
        let slot = ((p + n) & q_mask) as usize;
        let dst = (crate::arch::aarch64::paging::pa_to_va(cq) as *mut u64).add(slot * CMDQ_ENT_DWORDS);
        core::ptr::write_volatile(dst, sync[0]);
        core::ptr::write_volatile(dst.add(1), sync[1]);
        core::arch::asm!("dsb ishst", options(nomem, nostack));
        let new_prod = (prod + total) & 0x7fff_ffff;
        core::ptr::write_volatile(prod_reg, new_prod);
        // Poll until the consumer catches up (CMD_SYNC completion).
        let want = new_prod & q_mask;
        let mut spins = 0u32;
        while spins < 1_000_000 {
            let c = core::ptr::read_volatile(cons_reg) & 0x7fff_ffff;
            if (c & q_mask) == want { return true; }
            spins += 1;
        }
        false
    }
}

/// Invalidate the SMMU's cached STE for `sid` (CMD_CFGI_STE + CMD_SYNC).
pub fn invalidate_ste(base: u64, sid: u16) -> bool {
    if base == 0 { return false; }
    cmdq_issue(base, &[cmd_cfgi_ste(sid as u32)])
}

/// Invalidate the stage-2 IOTLB for `vmid` covering `ipa` (4 KiB leaf):
/// CMD_TLBI_S2_IPA + CMD_SYNC. Called after unmap/map updates so the device
/// cannot keep using a stale translation after a DMA permission is revoked.
pub fn invalidate_iotlb(base: u64, vmid: u16, ipa: u64) -> bool {
    if base == 0 { return false; }
    cmdq_issue(base, &[cmd_tlbi_s2_ipa(vmid, ipa)])
}

/// Drain the event queue: read every pending 32-byte event (fault records)
/// and advance EVTQ_CONS. Returns the number of events drained; writes the
/// first event's (id, sid, syndrome) into `first` when non-zero.
pub fn evtq_drain(base: u64, first: Option<&mut (u8, u32, u64)>) -> usize {
    let (_, eq) = match ensure_queues() { Some(q) => q, None => return 0 };
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    unsafe {
        let cons_reg = crate::arch::aarch64::paging::pa_to_va(base + 0xac) as *mut u32;
        let mut cons = core::ptr::read_volatile(cons_reg) & 0x7fff_ffff;
        let q_mask = (1u32 << EVTQ_LOG2SIZE) - 1;
        let mut n = 0usize;
        let mut first_slot: Option<(u8, u32, u64)> = None;
        loop {
            let slot = (cons & q_mask) as usize;
            let src = (crate::arch::aarch64::paging::pa_to_va(eq) as *const u64).add(slot * EVTQ_ENT_DWORDS);
            let w0 = core::ptr::read_volatile(src);
            // EVTQ_0: ID[7:0], SID[63:32]; EVTQ_1: event-specific low bits.
            let id = (w0 & 0xff) as u8;
            let sid = ((w0 >> 32) & 0xffff_ffff) as u32;
            // A zero event word (or ID=0) means the slot is empty (no event).
            if id == 0 { break; }
            let w1 = core::ptr::read_volatile(src.add(1));
            if first_slot.is_none() { first_slot = Some((id, sid, w1)); }
            // Clear the slot after consuming (the SMMU writes events into the
            // ring; zeroing keeps the next empty check valid).
            core::ptr::write_volatile(src as *mut u64, 0);
            core::ptr::write_volatile(src.add(1) as *mut u64, 0);
            core::ptr::write_volatile(src.add(2) as *mut u64, 0);
            core::ptr::write_volatile(src.add(3) as *mut u64, 0);
            cons = (cons + 1) & 0x7fff_ffff;
            n += 1;
            if n >= 128 { break; }
        }
        if n > 0 {
            core::arch::asm!("dsb ishst", options(nomem, nostack));
            core::ptr::write_volatile(cons_reg, cons);
        }
        if let (Some(dst), Some((id, sid, syn))) = (first, first_slot) {
            *dst = (id, sid, syn);
        }
        n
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
        let cr0 = crate::arch::aarch64::paging::pa_to_va(base + SMMU_CR0) as *mut u32;
        let cr0ack = crate::arch::aarch64::paging::pa_to_va(base + SMMU_CR0ACK) as *const u32;
        let strtab = crate::arch::aarch64::paging::pa_to_va(base + SMMU_STRTAB_BASE) as *mut u64;
        let cfg = crate::arch::aarch64::paging::pa_to_va(base + SMMU_STRTAB_BASE_CFG) as *mut u32;
        core::ptr::write_volatile(cr0, 0);
        // STRTAB_BASE_ADDR_MASK = bits 51:6; STE table is 4 KiB aligned.
        core::ptr::write_volatile(strtab, ste_tbl & 0x000f_ffff_ffff_ffc0);
        core::ptr::write_volatile(cfg, STRTAB_CFG_LINEAR | STRTAB_LOG2SIZE);
        // Command/event queues: program their bases and enable them together
        // with SMMUEN (the model requires the queues before CMDQEN/EVTQEN).
        let mut want = SMMU_CR0_SMMUEN;
        if let Some((cq, eq)) = ensure_queues() {
            core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x90) as *mut u64, q_base(cq, CMDQ_LOG2SIZE));
            core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0xa0) as *mut u64, q_base(eq, EVTQ_LOG2SIZE));
            // Producer/consumer pointers start at 0 (fresh queues).
            core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x98) as *mut u32, 0);
            core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x9c) as *mut u32, 0);
            core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0xa8) as *mut u32, 0);
            core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0xac) as *mut u32, 0);
            want |= SMMU_CR0_EVTQEN | SMMU_CR0_CMDQEN;
        }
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
    let ste_tbl = match stream_table() { Some(t) => t, None => return false };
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
        let id = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x04) as *const u32);
        let cr0 = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + SMMU_CR0) as *const u32);
        let cr0ack = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + SMMU_CR0ACK) as *const u32);
        let strtab = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + SMMU_STRTAB_BASE) as *const u64);
        let cfg = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + SMMU_STRTAB_BASE_CFG) as *const u32);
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
        Some((core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x60) as *const u32),
              core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x64) as *const u32)))
    }
}

/// Clear the SMMU GERROR sticky bits (write back GERRORN masked to the
/// pending GERROR bits: W1C on GERRORN). Returns true if anything was cleared.
pub fn smmu_clear_gerror(base: u64) -> bool {
    if base == 0 { return false; }
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, base); }
    unsafe {
        let g = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x60) as *const u32) & 0x1fd;
        let gn = core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x64) as *const u32);
        let pend = g & !gn;
        if pend == 0 { return false; }
        core::ptr::write_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x64) as *mut u32, gn | pend);
        core::ptr::read_volatile(crate::arch::aarch64::paging::pa_to_va(base + 0x60) as *const u32) & 0x1fd == 0
    }
}

/// SMMUv3 STE validity check via the architectural STE word-0 fields:
/// present (bit0=1), config = S2_TRANS (bits 3:1 = 6), S2TTB (bits 51:12).
/// (The kernel writes S2 translation STEs; the exact bit layout follows the
/// ARM SMMUv3 spec / Linux arm-smmu-v3.h STRTAB_STE_0_*.)
pub fn ste_parse(w0: u64, w1: u64) -> (bool, u32, u64, u64) {
    ((w0 & 1 != 0), ((w0 >> 1) & 7) as u32, w0 & 0x0000_ffff_ffff_f000, w1)
}

