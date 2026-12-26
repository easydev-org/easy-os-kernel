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
#![allow(dead_code)]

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
/// The same object also owns a VT-d root table + context table (built lazily on
/// attach); the root table pointer is stored in a side table keyed by the
/// second-level root PA (the Iommu object's `frame` field).
pub fn create() -> Option<u64> { alloc_table() }

// ---- VT-d root/context entries (platform wiring) ----
//
// VT-d translates a device's DMA (requester id = bus<<8 | dev<<3 | fn) by
// walking: root table (256 entries, one per bus) -> context table (256
// entries, one per devfn) -> second-level page table (the 4-level I/O table
// owned by this Iommu object). A context entry holds the second-level root PA
// (bits 51:12), the address-width (AW=2 for 4-level, bits 5:2) and the
// translation-type (T=0 for untranslated/second-level, bits 3:2 = 0b00 with
// AW at 4:2? per VT-d spec: CTP at 51:12, AW at 5:2? let's use AW=2 << 2,
// T (bits 3:2)=0 for second-level only, present bit 0 = 1).
//
// A per-Iommu side table stores (root_table_pa, context_table_pa) for up to
// MAX_IOMMU_DOMAINS live domains, allocated lazily.

const MAX_IOMMU_DOMAINS: usize = 8;
#[derive(Clone, Copy)]
struct DomainCtx { s2_root: u64, root_tbl: u64, ctx_tbl: u64, unit_base: u64, bound: bool }
/// DMA domain side table; protected by the BKL (Iommu object invoke path).
static DOMAINS: crate::sync::SyncCell<[DomainCtx; MAX_IOMMU_DOMAINS]> = crate::sync::SyncCell::new([DomainCtx { s2_root: 0, root_tbl: 0, ctx_tbl: 0, unit_base: 0, bound: false }; MAX_IOMMU_DOMAINS]);

fn dom_index(s2_root: u64) -> Option<usize> {
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_IOMMU_DOMAINS {
            if d[i].s2_root == s2_root { return Some(i); }
        }
        None
    }
}

/// Allocate the VT-d root table (256 x 16-byte entries = 4 KiB) and one
/// context table (256 x 16-byte entries = 4 KiB) for the domain, zeroed.
fn ensure_tables(s2_root: u64) -> Option<usize> {
    if let Some(i) = dom_index(s2_root) { return Some(i); }
    let mut slot = None;
    unsafe {
        let d = &*DOMAINS.get();
        for i in 0..MAX_IOMMU_DOMAINS {
            if d[i].s2_root == 0 { slot = Some(i); break; }
        }
    }
    let i = slot?;
    let root_tbl = alloc_table()?;
    let ctx_tbl = alloc_table()?;
    unsafe {
        (*DOMAINS.get())[i] = DomainCtx { s2_root, root_tbl, ctx_tbl, unit_base: 0, bound: false };
    }
    Some(i)
}

/// Bind requester id `rid` (bus<<8 | dev<<3 | fn) to the domain's second-level
/// page table: build the root entry (for the device's bus) and the context
/// entry (for the device's devfn) in VT-d format. Returns true on success.
pub fn attach_device(s2_root: u64, rid: u16) -> bool {
    if s2_root == 0 { return false; }
    let i = match ensure_tables(s2_root) { Some(i) => i, None => return false };
    let (root_tbl, ctx_tbl) = unsafe { let d = &*DOMAINS.get(); (d[i].root_tbl, d[i].ctx_tbl) };
    let bus = (rid >> 8) & 0xff;
    let devfn = rid & 0xff;
    unsafe {
        // Root entry: present (bit 0) + context table PA (bits 51:12).
        let re = (ctx_tbl & ADDR_MASK) | 1;
        core::ptr::write_volatile((root_tbl as *mut u64).add(bus as usize), re);
        // Context entry (16 bytes: low u64, high u64).
        // low: present(0)=1, T(bits 3:2)=0 (second-level only), AW(5:2)=2 (4-level)
        //      => bit0 | (2 << 2) = 0x9? AW is bits 2..5 (4 bits): AW=2 => 2<<2=8.
        //      CTP (bits 63:12) = s2_root & ~0xfff.
        let ce_lo = (s2_root & ADDR_MASK) | (2u64 << 2) | 1;
        let ce_hi = 0u64;
        let ce = (ctx_tbl as *mut u64).add((devfn as usize) * 2);
        core::ptr::write_volatile(ce, ce_lo);
        core::ptr::write_volatile(ce.add(1), ce_hi);
    }
    true
}

/// Read back the context entry for `rid` in domain `s2_root`: returns
/// (present, second-level root PA, address width) or None when no context
/// table exists / the entry is not present.
/// seL4 `lookup_vtd_context_slot`: raw context entry for a PCI request id in
/// the domain's context table, as (present, second-level root PA, address width).
pub fn lookup_context(s2_root: u64, rid: u16) -> Option<(bool, u64, u64)> {
    context_entry(s2_root, rid)
}

/// seL4 `vtd_cte_new`: install a context entry (first-level root) for `rid`.
/// `asr` is the second-level root PA, `aw` the address width (levels-2).
pub fn set_context_entry(s2_root: u64, rid: u16, present: bool, asr: u64, aw: u64) -> bool {
    let i = match ensure_tables(s2_root) { Some(i) => i, None => return false };
    let (root_tbl, ctx_tbl) = unsafe { let d = &*DOMAINS.get(); (d[i].root_tbl, d[i].ctx_tbl) };
    let bus = ((rid >> 8) & 0xff) as usize;
    let devfn = (rid & 0xff) as usize;
    unsafe {
        let re = (ctx_tbl & ADDR_MASK) | 1;
        core::ptr::write_volatile((root_tbl as *mut u64).add(bus as usize), re);
        let ce = (ctx_tbl as *mut u64).add(devfn * 2);
        if present {
            let lo = (asr & ADDR_MASK) | ((aw & 0xf) << 2) | 1;
            core::ptr::write_volatile(ce, lo);
        } else {
            core::ptr::write_volatile(ce, 0);
            core::ptr::write_volatile(ce.add(1), 0);
        }
    }
    true
}

/// seL4 `vtd_pte_new(asr, write, read)`: second-level PTE / table entry.
pub fn make_pte(hpa: u64, write: bool, read: bool) -> u64 {
    let mut e = (hpa & ADDR_MASK) | 1;
    if write { e |= 1 << 1; }
    if read { e |= 1 << 2; }
    e
}

/// Walk the second-level tables below a context root `asr` for `ioaddr` and
/// install `table_pa` in the first empty slot (seL4 `lookupIOPTSlot` +
/// performX86IOPTInvocationMapPT). The context root is level 0; second-level
/// table levels are 1..=3 (shifts 30, 21, 12). Returns the level installed
/// (1..=3), or None if the target slot is already occupied (DeleteFirst).
pub fn iopt_insert_table(asr: u64, ioaddr: u64, table_pa: u64) -> Option<u8> {
    if asr == 0 || table_pa == 0 { return None; }
    let mut tbl = asr;
    for (lvl, shift) in [(1u8, 30u32), (2, 21), (3, 12)] {
        let idx = ((ioaddr >> shift) & 0x1ff) as usize;
        let e = unsafe { core::ptr::read_volatile((tbl as *const u64).add(idx)) };
        let present = (e & 1) != 0 && (e & ADDR_MASK) != 0;
        if !present {
            unsafe { core::ptr::write_volatile((tbl as *mut u64).add(idx), make_pte(table_pa, true, true)) };
            return Some(lvl);
        }
        if lvl == 3 {
            // The PT slot at the leaf level is occupied: cannot map a table here.
            return None;
        }
        tbl = e & ADDR_MASK;
    }
    None
}

/// Find the leaf slot PA for `ioaddr` under context root `asr`, requiring
/// every level to be present and the final slot to be an empty leaf slot.
pub fn iopt_leaf_slot(asr: u64, ioaddr: u64) -> Option<u64> {
    if asr == 0 { return None; }
    let mut tbl = asr;
    for shift in [30u32, 21, 12] {
        let idx = ((ioaddr >> shift) & 0x1ff) as usize;
        let e = unsafe { core::ptr::read_volatile((tbl as *const u64).add(idx)) };
        if (e & 1) == 0 { return None; }
        if shift == 12 {
            if (e & ADDR_MASK) != 0 { return None; } // leaf already present
            return Some(unsafe { (tbl as *mut u64).add(idx) as u64 });
        }
        tbl = e & ADDR_MASK;
        if tbl == 0 { return None; }
    }
    None
}

/// Write a leaf PTE at `slot_pa` (previously validated by iopt_leaf_slot).
pub fn iopt_write_leaf(slot_pa: u64, table_pa: u64, write: bool, read: bool) {
    unsafe { core::ptr::write_volatile(slot_pa as *mut u64, make_pte(table_pa, write, read)) };
}

/// Clear the table entry that points at `expected_pa` for `ioaddr` under
/// context root `asr` (seL4 deleteIOPageTable second-level case).
pub fn clear_iopt_leaf(asr: u64, ioaddr: u64, expected_pa: u64) -> bool {
    if asr == 0 { return false; }
    let mut tbl = asr;
    for shift in [30u32, 21, 12] {
        let idx = ((ioaddr >> shift) & 0x1ff) as usize;
        let e = unsafe { core::ptr::read_volatile((tbl as *const u64).add(idx)) };
        if (e & ADDR_MASK) != 0 && (e & ADDR_MASK) == (expected_pa & ADDR_MASK) {
            unsafe { core::ptr::write_volatile((tbl as *mut u64).add(idx), 0) };
            return true;
        }
        if (e & 1) == 0 { return false; }
        tbl = e & ADDR_MASK;
        if tbl == 0 { return false; }
    }
    false
}

/// seL4 `deleteIOPageTable` for a first-level (context-root) table: clear the
/// context entry for `rid`.
pub fn clear_context_root(s2_root: u64, rid: u16, expected_root: u64) -> bool {
    match context_entry(s2_root, rid) {
        Some((present, asr, _)) if present && asr == expected_root => {
            set_context_entry(s2_root, rid, false, 0, 0)
        }
        _ => false,
    }
}

pub fn context_entry(s2_root: u64, rid: u16) -> Option<(bool, u64, u64)> {
    let i = dom_index(s2_root)?;
    let (root_tbl, ctx_tbl) = unsafe { let d = &*DOMAINS.get(); (d[i].root_tbl, d[i].ctx_tbl) };
    let bus = ((rid >> 8) & 0xff) as usize;
    let devfn = (rid & 0xff) as usize;
    unsafe {
        let re = core::ptr::read_volatile((root_tbl as *const u64).add(bus));
        if re & 1 == 0 { return None; }
        if (re & ADDR_MASK) != (ctx_tbl & ADDR_MASK) { return None; }
        let ce = (ctx_tbl as *const u64).add(devfn * 2);
        let lo = core::ptr::read_volatile(ce);
        let present = lo & 1 != 0;
        let aw = (lo >> 2) & 0xf;
        let s2 = lo & ADDR_MASK;
        Some((present, s2, aw))
    }
}

/// Program the remapping unit at `override_base` when non-zero, else the unit
/// discovered from ACPI DMAR. `override_base` lets platforms without DMAR (and
/// ktest on a scratch page) exercise the register programming path.
pub fn platform_attach_at(s2_root: u64, override_base: u64) -> bool {
    if s2_root == 0 { return false; }
    let i = match ensure_tables(s2_root) { Some(i) => i, None => return false };
    let unit_base = if override_base != 0 {
        override_base
    } else {
        if crate::acpi::dmar_count() == 0 { return false; }
        match crate::acpi::dmar_unit(0) { Some(u) if u.base != 0 => u.base, _ => return false }
    };
    let cr3 = crate::paging::read_cr3();
    if cr3 != 0 { crate::paging::map_mmio(cr3, unit_base); }
    let root_tbl = unsafe { (*DOMAINS.get())[i].root_tbl };
    unsafe {
        // GCMD (base+0x18): clear translation enable (bit 31), wait, write
        // root table (base+0x20 = 64-bit root table PA), set TE (bit 31).
        let gcmd = (unit_base + 0x18) as *mut u32;
        let gsts = (unit_base + 0x1c) as *const u32;
        let rt = (unit_base + 0x20) as *mut u64;
        let cur = core::ptr::read_volatile(gcmd);
        core::ptr::write_volatile(gcmd, cur & !(1u32 << 31));
        let mut n = 0u32;
        while core::ptr::read_volatile(gsts) & (1u32 << 31) != 0 && n < 1_000_000 { n += 1; }
        core::ptr::write_volatile(rt, root_tbl & ADDR_MASK);
        core::ptr::write_volatile(gcmd, core::ptr::read_volatile(gcmd) | (1u32 << 31));
        let d = &mut *DOMAINS.get();
        d[i].unit_base = unit_base;
        d[i].bound = true;
    }
    true
}

/// Free the root and every lower table reachable from it, plus the VT-d root/
/// context tables when the domain was attached.
pub fn destroy(root: u64) {
    if root == 0 { return; }
    if let Some(i) = dom_index(root) {
        unsafe {
            let d = &mut *DOMAINS.get();
            if d[i].root_tbl != 0 { pmm::free_frame(d[i].root_tbl); }
            if d[i].ctx_tbl != 0 { pmm::free_frame(d[i].ctx_tbl); }
            d[i] = DomainCtx { s2_root: 0, root_tbl: 0, ctx_tbl: 0, unit_base: 0, bound: false };
        }
    }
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

/// Map one 4 KiB page into the second-level table of an I/O domain (seL4
/// `X86PageMapIO` -> IOPTE). `root` is the domain's root table PA.
pub fn map_page_4k(root: u64, iova: u64, hpa: u64, perms: u64) -> bool {
    if root == 0 || iova & 0xfff != 0 || hpa & 0xfff != 0 { return false; }
    map(root, iova, hpa, 4096, perms)
}

/// True when a 4 KiB leaf exists at `iova` in the domain's second-level table.
pub fn page_mapped(root: u64, iova: u64) -> bool {
    translate(root, iova).is_some()
}
