//! Intel VT-d IOMMU — seL4 `CONFIG_IOMMU` / `plat/pc99/machine/intel-vtd.c` +
//! `arch/x86/object/iospace.c` model.
//!
//! Kernel-global state (seL4 `x86KSvtdRootTable`):
//!   * one VT-d root table (256 entries, one per PCI bus) pointing at a
//!     context table (256 x 16-byte context entries, one per devfn);
//!   * the remapping units are programmed at boot (`vtd_enable`): RTADDR,
//!     SRTP, global context/IOTLB invalidation, fault-event MSI to
//!     `int_iommu` (vector 0x9c), write-buffer flush, TE.
//!
//! An `IOSpace` capability is just CapData `(domainID, pci_request_id)`; the
//! `IOPageTable` capability is a 4 KiB table page (base pointer) plus its
//! mapping state. A device context entry points at the second-level I/O page
//! table root (`AW = levels - 2`). io_address is translated by a 4-level
//! second-level table walk (9-bit indices at shifts 39/30/21/12).
//!
//! Entry formats follow seL4 `hardware.bf`:
//!   * vtd_pte: addr bits 63:12, write bit 1, read bit 0 (VT-d second-level);
//!   * vtd_cte: present bit 0, translation type 3:2, ASR 63:12 (low word);
//!              AW bits 2:0, RMRR bit 3, DID bits 23:8 (high word);
//!   * vtd_rte: ctp bits 63:12, present bit 0.
//!
//! Faults: seL4 reserves `irq_iommu` (`int_iommu = 156`, vector 0x9c) and
//! `handleReservedIRQ` calls `vtd_handle_fault()`, which prints each fault
//! record and clears its F bit (plus primary-fault-overflow). There is no
//! user-space fault notification in seL4.
#![allow(dead_code)]

use crate::pmm;
use crate::sync::SyncCell;

/// VT-d second-level PTE bits (seL4 `vtd_pte_new(addr, write, read)`).
pub const R: u64 = 1 << 0;
pub const W: u64 = 1 << 1;

const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const INDEX_BITS: u32 = 9;
/// seL4 `x86KSnumIOPTLevels` with 4-level second-level translation
/// (`SAGAW_4_LEVEL`); boot_task reports BI_NUM_IOPT_LEVELS = 4 when a DMAR
/// unit exists.
pub const LEVELS: u32 = 4;
/// seL4 `int_iommu` (include/plat/pc99/plat/machine.h) = 156 = vector 0x9c.
pub const INT_IOMMU: u8 = 156;

// VT-d register offsets from a remapping unit's base.
const IOTLB_REG: u64 = 0x08;
const CAP_REG: u64 = 0x08;
const ECAP_REG: u64 = 0x10;
const GCMD_REG: u64 = 0x18;
const GSTS_REG: u64 = 0x1c;
const RTADDR_REG: u64 = 0x20;
const CCMD_REG: u64 = 0x28;
const FSTS_REG: u64 = 0x34;
const FECTL_REG: u64 = 0x38;
const FEDATA_REG: u64 = 0x3c;
const FEADDR_REG: u64 = 0x40;
const FEUADDR_REG: u64 = 0x44;

const ICC: u32 = 31; // high word of CCMD: Invalidate Context Cache
const CIRG: u32 = 29; // high word of CCMD: Context Invalidation Granularity
const IVT: u32 = 31; // high word of IOTLB: Invalidate IOTLB
const IIRG: u32 = 28; // high word of IOTLB: IOTLB Invalidation Granularity
const DMA_TLB_READ_DRAIN: u32 = 1 << 17;
const DMA_TLB_WRITE_DRAIN: u32 = 1 << 16;
const SRTP: u32 = 30;
const RTPS: u32 = 30;
const TE: u32 = 31;
const TES: u32 = 31;
const WBF: u32 = 27;
const WBFS: u32 = 27;

const MAX_UNITS: usize = 8;

static ROOT_TABLE: SyncCell<u64> = SyncCell::new(0);
static CTX_TABLES: SyncCell<[u64; 256]> = SyncCell::new([0; 256]);
static UNIT_BASES: SyncCell<[u64; MAX_UNITS]> = SyncCell::new([0; MAX_UNITS]);
static UNIT_COUNT: SyncCell<usize> = SyncCell::new(0);

#[inline]
fn rd32(base: u64, off: u64) -> u32 {
    unsafe { core::ptr::read_volatile((kdev_va(base) + off) as *const u32) }
}
#[inline]
fn wr32(base: u64, off: u64, v: u32) {
    unsafe { core::ptr::write_volatile((kdev_va(base) + off) as *mut u32, v) };
}

/// Kernel virtual address of a VT-d unit register page (seL4 maps each DRHU
/// page at PPTR_DRHU_START + i*PAGE via the KDEV page table).
fn kdev_va(base_pa: u64) -> u64 {
    // The VT-d register page lives in the KDEV window (PCD|PWT|global 4 KiB
    // PTE installed by map_mmio_global), exactly like seL4's PPTR_DRHU_START.
    let va = crate::arch::x86_64::paging::kdev_va_for(base_pa);
    if va != 0 { return va; }
    crate::arch::x86_64::paging::map_mmio_global(base_pa)
}

/// The global VT-d root table physical address (0 before `create()`).
pub fn root_table() -> u64 { unsafe { *ROOT_TABLE.get() } }

fn ensure_root_table() -> u64 {
    let r = root_table();
    if r != 0 { return r; }
    let f = match pmm::alloc_frame() { Some(f) => f, None => return 0 };
    unsafe {
        core::ptr::write_bytes(crate::arch::pa_to_va(f) as *mut u8, 0, pmm::FRAME_SIZE);
        *ROOT_TABLE.get() = f;
    }
    f
}

/// Allocate the global VT-d root table (seL4 `x86KSvtdRootTable`: one boot
/// allocation, never freed by IOSpace finalisation). Returns its physical
/// address.
pub fn create() -> Option<u64> {
    let r = ensure_root_table();
    if r == 0 { None } else { Some(r) }
}

/// Context table for PCI bus `bus` (lazily allocated; seL4 allocates one per
/// bus at boot). The root-table entry is installed when the table is created.
fn ctx_table_for_bus(bus: usize, create_if_missing: bool) -> u64 {
    if bus >= 256 { return 0; }
    let existing = unsafe { (*CTX_TABLES.get())[bus] };
    if existing != 0 { return existing; }
    if !create_if_missing { return 0; }
    let rt = ensure_root_table();
    if rt == 0 { return 0; }
    let ct = match pmm::alloc_frame() { Some(f) => f, None => return 0 };
    unsafe {
        core::ptr::write_bytes(crate::arch::pa_to_va(ct) as *mut u8, 0, pmm::FRAME_SIZE);
        (*CTX_TABLES.get())[bus] = ct;
        // vtd_rte: present bit 0, ctp bits 63:12.
        core::ptr::write_volatile((crate::arch::pa_to_va(rt) as *mut u64).add(bus), (ct & ADDR_MASK) | 1);
    }
    ct
}

// ---- context entries -------------------------------------------------------

/// Read context entry `rid` (bus<<8 | dev<<3 | fun) as `(low, high)`.
fn cte_read(rid: u16) -> Option<(u64, u64)> {
    let bus = ((rid >> 8) & 0xff) as usize;
    let devfn = (rid & 0xff) as usize;
    let rt = root_table();
    if rt == 0 { return None; }
    let re = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(rt) as *const u64).add(bus)) };
    if re & 1 == 0 { return None; }
    let ct = re & ADDR_MASK;
    if ct == 0 { return None; }
    unsafe {
        let p = (crate::arch::pa_to_va(ct) as *const u64).add(devfn * 2);
        Some((core::ptr::read_volatile(p), core::ptr::read_volatile(p.add(1))))
    }
}

/// Write context entry `rid`. `lo`/`hi` are the seL4 `vtd_cte` words.
fn cte_write(rid: u16, lo: u64, hi: u64) -> bool {
    let bus = ((rid >> 8) & 0xff) as usize;
    let devfn = (rid & 0xff) as usize;
    let ct = ctx_table_for_bus(bus, true);
    if ct == 0 { return false; }
    unsafe {
        let p = (crate::arch::pa_to_va(ct) as *mut u64).add(devfn * 2);
        core::ptr::write_volatile(p, lo);
        core::ptr::write_volatile(p.add(1), hi);
    }
    true
}

/// seL4 `vtd_cte_new(domainID, rmrr, aw, asr, tt, present)`.
fn cte_new(did: u16, rmrr: bool, aw: u64, asr: u64, tt: u64, present: bool) -> (u64, u64) {
    if !present { return (0, 0); }
    let lo = (asr & ADDR_MASK) | ((tt & 0x3) << 2) | 1;
    let hi = ((did as u64) << 8) | ((rmrr as u64) << 3) | (aw & 0x7);
    (lo, hi)
}

/// Present bit of a context entry.
#[inline]
fn cte_present(lo: u64) -> bool { lo & 1 != 0 }
/// Address space root (ASR) of a context entry.
#[inline]
fn cte_asr(lo: u64) -> u64 { lo & ADDR_MASK }

// ---- I/O page table entries ------------------------------------------------

/// seL4 `vtd_pte_new(addr, write, read)`: addr bits 63:12, write bit 1, read
/// bit 0 (VT-d second-level format).
#[inline]
pub fn pte_new(paddr: u64, write: bool, read: bool) -> u64 {
    (paddr & ADDR_MASK)
        | if write { W } else { 0 }
        | if read { R } else { 0 }
}
#[inline]
fn pte_addr(e: u64) -> u64 { e & ADDR_MASK }
/// seL4 `vtd_pte_ptr_get_write`: table-pointer entries are marked write=1.
#[inline]
fn pte_is_table(e: u64) -> bool { (e & W) != 0 }

/// seL4 `lookupIOPTSlot_resolve_levels`: walk `levels_to_resolve` levels down
/// from `tbl` for `translation` (io_address >> 12). Returns `(slot_pa,
/// levels_remaining)`.
fn lookup_resolve(tbl: u64, translation: u64, levels_to_resolve: u32, levels_remaining: u32)
    -> Option<(u64, u32)>
{
    if tbl == 0 { return None; }
    let mut tbl = tbl;
    let mut remaining = levels_remaining;
    loop {
        let shift = INDEX_BITS * (LEVELS - 1 - (levels_to_resolve - remaining));
        let idx = ((translation >> shift) & 0x1ff) as usize;
        let slot = tbl + (idx as u64) * 8;
        let e = unsafe { core::ptr::read_volatile(crate::arch::pa_to_va(slot) as *const u64) };
        if !pte_is_table(e) || remaining == 0 {
            return Some((slot, remaining));
        }
        let next = pte_addr(e);
        if next == 0 { return None; }
        tbl = next;
        remaining -= 1;
    }
}

/// seL4 `lookupIOPTSlot`.
fn lookup_iopt(root: u64, ioaddr: u64) -> Option<(u64, u32)> {
    if root == 0 { return None; }
    lookup_resolve(root, ioaddr >> 12, LEVELS - 1, LEVELS - 1)
}

// ---- register-level invalidation (seL4 invalidate_context_cache / iotlb) ---

fn units() -> ([u64; MAX_UNITS], usize) {
    unsafe { (*UNIT_BASES.get(), *UNIT_COUNT.get()) }
}

pub fn invalidate_context_cache() {
    let (bases, n) = units();
    for i in 0..n {
        let b = bases[i];
        if b == 0 { continue; }
        let mut spins = 0u32;
        while rd32(b, CCMD_REG + 4) & (1 << ICC) != 0 && spins < 1_000_000 { spins += 1; }
        // 64-bit CCMD: CIRG (global invalidation = 1) at bit 61, ICC at 63.
        wr32(b, CCMD_REG, 0);
        wr32(b, CCMD_REG + 4, (1 << CIRG) | (1 << ICC));
        let mut n = 0u32;
        while rd32(b, CCMD_REG + 4) & (1 << ICC) != 0 && n < 1_000_000 { n += 1; }
    }
}

fn iro_offset(b: u64) -> u64 {
    (((rd32(b, ECAP_REG) >> 8) & 0x3ff) as u64) * 16
}

pub fn invalidate_iotlb() {
    let (bases, n) = units();
    for i in 0..n {
        let b = bases[i];
        if b == 0 { continue; }
        let iro = iro_offset(b);
        let reg = b + iro + IOTLB_REG;
        let mut spins = 0u32;
        while rd32(reg, 4) & (1 << IVT) != 0 && spins < 1_000_000 { spins += 1; }
        // Global IOTLB invalidation: IIRG=1 at bit 60, drains, IVT bit 63.
        wr32(reg, 0, 0);
        wr32(reg, 4, (1 << IIRG) | (1 << IVT) | DMA_TLB_READ_DRAIN | DMA_TLB_WRITE_DRAIN);
        let mut n = 0u32;
        while rd32(reg, 4) & (1 << IVT) != 0 && n < 1_000_000 { n += 1; }
    }
}

// ---- capability-level operations (seL4 decodeX86IOPT/IOMap/iospace.c) ------

/// seL4 `decodeX86IOPTInvocation` (Map): map IOPageTable `table_pa` into the
/// device `rid`'s IO address space at `ioaddr` (2 MiB aligned by seL4).
/// Returns the cap level (0 = context root, 1..=4 = table at that level), or
/// a seL4 error code.
pub fn map_iopt(rid: u16, domain_id: u16, ioaddr: u64, table_pa: u64) -> Result<u8, u64> {
    use crate::abi::*;
    if table_pa == 0 { return Err(SE_INVALID_CAPABILITY); }
    // seL4: io_address = arg & ~MASK(VTD_PT_INDEX_BITS + seL4_PageBits) (2 MiB).
    let ioaddr = ioaddr & !0x1f_ffff;
    let (lo, hi) = cte_read(rid).unwrap_or((0, 0));
    if !cte_present(lo) {
        // seL4 decodeX86IOPTInvocation: the context-root vtd_cte carries the
        // DomainID; a zero DomainID is invalid.
        if domain_id == 0 { return Err(SE_INVALID_CAPABILITY); }
        let (nlo, nhi) = cte_new(domain_id, false, (LEVELS - 2) as u64, table_pa, 0, true);
        if !cte_write(rid, nlo, nhi) { return Err(SE_NOT_ENOUGH_MEMORY); }
        invalidate_context_cache();
        invalidate_iotlb();
        return Ok(0);
    }
    let asr = cte_asr(lo);
    let (slot, remaining) = match lookup_iopt(asr, ioaddr) {
        Some(v) => v,
        None => return Err(SE_FAILED_LOOKUP),
    };
    let _ = hi;
    let cur = unsafe { core::ptr::read_volatile(crate::arch::pa_to_va(slot) as *const u64) };
    if pte_addr(cur) != 0 { return Err(SE_DELETE_FIRST); }
    unsafe { core::ptr::write_volatile(crate::arch::pa_to_va(slot) as *mut u64, pte_new(table_pa, true, true)); }
    invalidate_context_cache();
    invalidate_iotlb();
    Ok((LEVELS - remaining) as u8)
}

/// seL4 `X86PageMapIO` (decodeX86IOMapInvocation): install a 4 KiB leaf for a
/// Frame into the `rid` domain's IOPT at `ioaddr`.
pub fn map_iopage(rid: u16, ioaddr: u64, hpa: u64, write: bool, read: bool) -> Result<(), u64> {
    use crate::abi::*;
    let ioaddr = ioaddr & !0xfff;
    let (lo, _hi) = cte_read(rid).unwrap_or((0, 0));
    if !cte_present(lo) { 
        return Err(SE_FAILED_LOOKUP); }
    let asr = cte_asr(lo);
    let (slot, remaining) = match lookup_iopt(asr, ioaddr) {
        Some(v) => v,
        None => return Err(SE_FAILED_LOOKUP),
    };
    if remaining != 0 { return Err(SE_FAILED_LOOKUP); }
    let cur = unsafe { core::ptr::read_volatile(crate::arch::pa_to_va(slot) as *const u64) };
    if pte_addr(cur) != 0 { return Err(SE_DELETE_FIRST); }
    unsafe { core::ptr::write_volatile(crate::arch::pa_to_va(slot) as *mut u64, pte_new(hpa, write, read)); }
    invalidate_iotlb();
    Ok(())
}

/// seL4 `unmapIOPage(frame cap)`: clear the leaf for `rid`/`ioaddr` only when
/// it still points at `frame_pa`.
pub fn unmap_iopage(rid: u16, ioaddr: u64, frame_pa: u64) {
    let (lo, _hi) = match cte_read(rid) { Some(v) => v, None => return };
    if !cte_present(lo) { return; }
    let asr = cte_asr(lo);
    if let Some((slot, remaining)) = lookup_iopt(asr, ioaddr) {
        if remaining != 0 { return; }
        let e = unsafe { core::ptr::read_volatile(crate::arch::pa_to_va(slot) as *const u64) };
        if pte_addr(e) == 0 || pte_addr(e) != (frame_pa & ADDR_MASK) { return; }
        unsafe { core::ptr::write_volatile(crate::arch::pa_to_va(slot) as *mut u64, 0); }
        invalidate_iotlb();
    }
}

/// seL4 `deleteIOPageTable(cap)`: detach a mapped IOPageTable from its parent
/// context entry (level 0) or from the IOPT tree slot at its mapped address.
pub fn delete_iopt(rid: u16, ioaddr: u64, level: u8, table_pa: u64) {
    let (lo, _hi) = match cte_read(rid) { Some(v) => v, None => return };
    if !cte_present(lo) { return; }
    if level == 0 {
        if cte_asr(lo) == (table_pa & ADDR_MASK) {
            cte_write(rid, 0, 0);
            invalidate_context_cache();
            invalidate_iotlb();
        }
        return;
    }
    let asr = cte_asr(lo);
    let lv = level as u32;
    if lv >= LEVELS { return; }
    if let Some((slot, _rem)) = lookup_resolve(asr, ioaddr >> 12, lv - 1, lv - 1) {
        let e = unsafe { core::ptr::read_volatile(crate::arch::pa_to_va(slot) as *const u64) };
        if pte_addr(e) == 0 || pte_addr(e) != (table_pa & ADDR_MASK) { return; }
        unsafe { core::ptr::write_volatile(crate::arch::pa_to_va(slot) as *mut u64, 0); }
        invalidate_iotlb();
    }
}

/// seL4 `unmapVTDContextEntry(io_space cap)`: clear the PCI device's context
/// entry (called when the final IOSpace capability is deleted). The global
/// VT-d root/context tables are kernel state and are not freed.
pub fn unmap_context(rid: u16) {
    let present = cte_read(rid).map(|(lo, _)| cte_present(lo)).unwrap_or(false);
    if present {
        cte_write(rid, 0, 0);
        invalidate_context_cache();
        invalidate_iotlb();
    }
}

// ---- VT-d fault handling (seL4 vtd_process_faults / vtd_handle_fault) -----

fn clear_fault(b: u64, fr: u64) {
    // Clear the F bit (write 1 to bit 31 of the record's last dword).
    wr32(b, (fr - b) + 12, 1 << 31);
}

fn process_faults(b: u64) {
    let cap_lo = rd32(b, CAP_REG);
    let cap_hi = rd32(b, CAP_REG + 4);
    // FRO: bits 33:24 of CAP in 16-byte units.
    let fro = ((((cap_lo >> 24) & 0xff) | ((cap_hi & 0x3) << 8)) as u64) * 16;
    let nfr = ((cap_hi >> 8) & 0xff) + 1;
    let fsts = rd32(b, FSTS_REG);
    if (fsts >> 1) & 1 == 0 { return; }
    let mut fri = (fsts >> 8) & 0xff;
    loop {
        let fr = b + fro + (fri as u64) * 16;
        let addr_lo = rd32(b, (fr - b));
        let addr_hi = rd32(b, (fr - b) + 4);
        let sid = rd32(b, (fr - b) + 8) & 0xffff;
        let w12 = rd32(b, (fr - b) + 12);
        if w12 & (1 << 31) == 0 { break; }
        let fault_type = (w12 >> 30) & 1;
        let reason = w12 & 0xff;
        let mut w = crate::serial::write_str;
        w("IOMMU: DMA ");
        w(if fault_type != 0 { "read" } else { "write" });
        w(" page fault from 0x");
        crate::serial::write_hex(sid as u64);
        w(" (bus: 0x"); crate::serial::write_hex(((sid >> 8) & 0xff) as u64);
        w("/dev: 0x"); crate::serial::write_hex(((sid >> 3) & 0x1f) as u64);
        w("/fun: 0x"); crate::serial::write_hex((sid & 0x7) as u64);
        w(") on address 0x"); crate::serial::write_hex(addr_hi as u64);
        w(":"); crate::serial::write_hex(addr_lo as u64);
        w(" with reason code 0x"); crate::serial::write_hex(reason as u64);
        w("\n");
        clear_fault(b, fr);
        fri = (fri + 1) % nfr;
        let nxt = b + fro + (fri as u64) * 16;
        if rd32(b, (nxt - b) + 12) & (1 << 31) == 0 { break; }
    }
    // Clear primary-fault overflow (PFO bit 0) so new faults are recorded.
    if rd32(b, FSTS_REG) & 1 != 0 { wr32(b, FSTS_REG, 1); }
}

/// seL4 `vtd_handle_fault`: called from the `irq_iommu` (vector 0x9c) handler.
pub fn handle_fault() {
    let (bases, n) = units();
    for i in 0..n {
        let b = bases[i];
        if b != 0 { process_faults(b); }
    }
}

// ---- unit programming (seL4 vtd_enable) ------------------------------------

fn attach_unit(root: u64, unit_base: u64) -> bool {
    if root == 0 || unit_base == 0 { return false; }
    // The VT-d register page must be mapped in the global kernel root: the
    // kernel touches it from fault handling / invalidation while arbitrary
    // user CR3s are active (seL4 maps the DRHU MMIO page in the kernel code).
    crate::paging::map_mmio_global(unit_base);
    // Fault-event MSI target: BSP's LAPIC, data = int_iommu.
    let lapic = 0xfee0_0000u64 | ((crate::cpu::lapic_id() as u64) << 12);
    unsafe {
        // RTADDR = root table PA; wait for GSTS.
        wr32(unit_base, RTADDR_REG, (root & 0xffff_ffff) as u32);
        wr32(unit_base, RTADDR_REG + 4, (root >> 32) as u32);
        let mut st = rd32(unit_base, GSTS_REG);
        st |= 1 << SRTP;
        wr32(unit_base, GCMD_REG, st);
        let mut spins = 0u32;
        while rd32(unit_base, GSTS_REG) & (1 << RTPS) == 0 && spins < 1_000_000 { spins += 1; }
        // Record the unit so invalidations / fault handling reach it.
        let cnt = &mut *UNIT_COUNT.get();
        let arr = &mut *UNIT_BASES.get();
        let mut known = false;
        for i in 0..*cnt {
            if arr[i] == unit_base { known = true; break; }
        }
        if !known {
            if *cnt >= MAX_UNITS { return false; }
            arr[*cnt] = unit_base;
            *cnt += 1;
        }
        invalidate_context_cache();
        invalidate_iotlb();
        // Fault event interrupt: MSI to LAPIC vector int_iommu.
        process_faults(unit_base);
        wr32(unit_base, FECTL_REG, 0);
        wr32(unit_base, FEDATA_REG, INT_IOMMU as u32);
        wr32(unit_base, FEADDR_REG, lapic as u32);
        wr32(unit_base, FEADDR_REG + 4, (lapic >> 32) as u32);
        wr32(unit_base, FEUADDR_REG, 0);
        wr32(unit_base, FEUADDR_REG + 4, 0);
        // Write-buffer flush (seL4: GCMD WBF, wait GSTS WBFS clear).
        let mut status = rd32(unit_base, GSTS_REG);
        status |= 1 << WBF;
        wr32(unit_base, GCMD_REG, status);
        let mut n = 0u32;
        while rd32(unit_base, GSTS_REG) & (1 << WBFS) != 0 && n < 1_000_000 { n += 1; }
        // Enable DMA translation (TE) and wait for TES.
        let mut g = rd32(unit_base, GSTS_REG);
        g |= 1 << TE;
        wr32(unit_base, GCMD_REG, g);
        let mut k = 0u32;
        while rd32(unit_base, GSTS_REG) & (1 << TES) == 0 && k < 1_000_000 { k += 1; }
    }
    true
}

/// seL4 `vtd_enable`: program every DMAR remapping unit with `root` and enable
/// translation. `override_base` (non-zero) programs a single supplied unit
/// base instead (test hook).
pub fn platform_attach_at(root: u64, override_base: u64) -> bool {
    if root == 0 { return false; }
    let cr3 = crate::paging::read_cr3();
    if override_base != 0 {
        if cr3 != 0 { crate::paging::map_mmio(cr3, override_base); }
        crate::paging::map_mmio_global(override_base);
        return attach_unit(root, override_base);
    }
    let n = crate::acpi::dmar_count();
    if n == 0 { return false; }
    let mut ok = true;
    for i in 0..n {
        match crate::acpi::dmar_unit(i) {
            Some(u) if u.base != 0 => {
                if cr3 != 0 { crate::paging::map_mmio(cr3, u.base); }
                crate::paging::map_mmio_global(u.base);
                if !attach_unit(root, u.base) { ok = false; }
            }
            _ => ok = false,
        }
    }
    ok
}

/// True when `iova` has a leaf mapping in the domain of `rid` (debug helper).
pub fn translate_for_rid(rid: u16, iova: u64) -> Option<u64> {
    let (lo, _) = cte_read(rid)?;
    if !cte_present(lo) { return None; }
    let (slot, remaining) = lookup_iopt(cte_asr(lo), iova)?;
    if remaining != 0 { return None; }
    let e = unsafe { core::ptr::read_volatile(crate::arch::pa_to_va(slot) as *const u64) };
    if pte_addr(e) == 0 { return None; }
    Some(pte_addr(e) | (iova & 0xfff))
}
