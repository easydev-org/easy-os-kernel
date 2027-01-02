//! aarch64 stage-2 translation (VTTBR_EL2) — the aarch64 analogue of the x86
//! EPT object. A 4-level 4 KiB-granule stage-2 table maps guest-physical
//! addresses (IPA) to host-physical addresses (HPA) for a Vcpu. The kernel
//! owns the tables (seL4 VSpace/PageTable model); ring 3 maps/unmaps/translates
//! through the Ept capability methods and programs VTTBR_EL2 only via
//! VCPU_SET_EPT (the kernel validates the root).
//!
//! Entry format (ARM ARM D5.4, stage 2, 4 KiB granule, 4 levels):
//!   L0/L1/L2 table:  valid(0)=1, type(1)=1, next-table PA[47:12]
//!   L2 block (2 MiB): valid=1, type=0, MemAttr[5:2]=0b1111 (normal WB),
//!                     S2AP[7:6] (R/W), AF(10)=1, SH[9:8]=0b11 (inner), XN[54]
//!   L3 page (4 KiB):  valid=1, type=1, MemAttr, S2AP, AF, SH, XN
//! S2AP encoding: 0b01 = read-only, 0b11 = read/write, 0b00 = no access.
#![allow(dead_code)]

use crate::pmm;

pub const S2_R: u64 = 1 << 0;   // logical permission bits (same as ept::R/W/X)
pub const S2_W: u64 = 1 << 1;
pub const S2_X: u64 = 1 << 2;
const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

const VALID: u64 = 1;
const TABLE: u64 = 1 << 1;
const AF: u64 = 1 << 10;
const SH_INNER: u64 = 3 << 8;
const MEMATTR_NORMAL: u64 = 0xf << 2; // stage-2 MemAttr[3:0] = 0b1111 (WB)
const MEMATTR_DEVICE: u64 = 0x0 << 2; // Device-nGnRnE (MemAttr 0b0000)
const S2AP_RW: u64 = 3 << 6;
const S2AP_RO: u64 = 1 << 6;
const XN: u64 = 1 << 54;

#[inline]
fn idx(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * level)) & 0x1ff) as usize
}

fn alloc_table() -> Option<u64> {
    let f = pmm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(crate::arch::aarch64::paging::pa_to_va(f) as *mut u8, 0, pmm::FRAME_SIZE) };
    Some(f)
}

/// Allocate a zeroed stage-2 root (L0) table. Returns its physical address.
pub fn create_root() -> Option<u64> { alloc_table() }

/// Invalidate the stage-2 translations after an I/O page-table update.
///
/// The combine stage-1+stage-2 invalidation `TLBI VMALLS12E1IS` is an EL2
/// instruction; when the kernel runs at EL1 (secure QEMU virt boot, i.e.
/// before any VCPU EL2 switch) it is UNDEFINED and traps. Detect the current
/// exception level and use the corresponding architectural instruction
/// (at EL2 the VMALLS12E1 variant invalidates stage-2; at EL1 the stage-1
/// `VMALLE1` broadcast avoids the UNDEF; the SMMU's own I/O TLB is maintained
/// through the SMMU command queue, a separate step).
pub fn tlbi_stage2() {
    let el: u64;
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack)); }
    let at_el2 = ((el >> 2) & 3) >= 2;
    if at_el2 {
        unsafe {
            core::arch::asm!("dsb ishst", "tlbi vmalls12e1is", "dsb ish", "isb", options(nomem, nostack));
        }
    } else {
        unsafe {
            core::arch::asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nomem, nostack));
        }
    }
}

pub fn destroy_root_children(root: u64) {
    if root == 0 { return; }
    tlbi_stage2();
    for i in 0..512usize {
        let e = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(root) as *const u64).add(i)) };
        if e & VALID == 0 || e & TABLE == 0 { continue; }
        let pa = e & ADDR_MASK;
        if pa != 0 { free_level(pa, 2); }
    }
}

pub fn destroy_root(root: u64) {
    if root == 0 { return; }
    destroy_root_children(root);
    pmm::free_frame(root);
}

fn free_level(table: u64, level: u32) {
    if level > 0 {
        for i in 0..512usize {
            let e = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(table) as *mut u64).add(i)) };
            if e & VALID == 0 || e & TABLE == 0 { continue; }
            let pa = e & ADDR_MASK;
            if pa != 0 { free_level(pa, level - 1); }
        }
    }
    pmm::free_frame(table);
}

fn ensure_child(table: u64, i: usize) -> Option<u64> {
    let e = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(table) as *mut u64).add(i)) };
    if e & VALID != 0 {
        // An existing table entry is followed; an existing block leaf (valid
        // with type=0) blocks the walk (seL4 Page_Map returns a conflict, it
        // never overwrites a leaf with a new table).
        if e & TABLE == 0 { return None; }
        let pa = e & ADDR_MASK;
        if pa != 0 { return Some(pa); }
    }
    let child = alloc_table()?;
    unsafe { core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(table) as *mut u64).add(i), child | VALID | TABLE) };
    Some(child)
}

fn leaf_attr(perms: u64, cacheable: bool) -> u64 {
    // seL4 makeUserPagePTE (ARM): cacheable memory is Normal WB with the
    // inner-shareable attribute; non-cacheable memory is Device-nGnRnE with
    // SH = 0 (device mappings must not carry a shareable attribute).
    let memattr = if cacheable { MEMATTR_NORMAL } else { MEMATTR_DEVICE };
    let share = if cacheable { SH_INNER } else { 0 };
    let mut a = VALID | AF | share | memattr;
    if perms & S2_W != 0 { a |= S2AP_RW; } else { a |= S2AP_RO; }
    if perms & S2_X == 0 { a |= XN; }
    a
}

/// Map IPA `[gpa, gpa+size)` -> HPA `[hpa, hpa+size)` (4 KiB or 2 MiB leaves,
/// `perms` = S2_R/S2_W/S2_X). Refuses conflicts and misalignment.
pub fn map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    // seL4_ARM_Default_VMAttributes = 0x03 (Cacheable | Parity).
    map_attr(root, gpa, hpa, size, perms, 0x03)
}

/// Map with seL4 VMAttributes (ARM: bit0 Cacheable, bit1 Parity, bit2 XN).
pub fn map_attr(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64, attrs: u64) -> bool {
    // seL4 ARM VMAttributes: bit0 Cacheable, bit1 Parity, bit2 XN. Non-cacheable
    // memory uses Device-nGnRnE (MemAttr 0b0000), cacheable uses Normal WB
    // (MemAttr 0b1111); XN forces execute-never.
    let cacheable = attrs & 1 != 0;
    let xn = attrs & 4 != 0;
    let mut p = perms;
    if xn { p &= !S2_X; }
    map_inner(root, gpa, hpa, size, p, cacheable)
}

fn map_inner(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64, cacheable: bool) -> bool {
    if root == 0 || (size != 0x1000 && size != 0x20_0000) { return false; }
    if gpa & (size - 1) != 0 || hpa & (size - 1) != 0 { return false; }
    let i0 = idx(gpa, 3);
    let i1 = idx(gpa, 2);
    let i2 = idx(gpa, 1);
    let i3 = idx(gpa, 0);
    let l1 = match ensure_child(root, i0) { Some(t) => t, None => return false };
    let l2 = match ensure_child(l1, i1) { Some(t) => t, None => return false };
    if size == 0x20_0000 {
        let e = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l2) as *mut u64).add(i2)) };
        if e & VALID != 0 { return false; }
        let attr = leaf_attr(perms, cacheable) & !TABLE; // block descriptor (type=0)
        unsafe { core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(l2) as *mut u64).add(i2), (hpa & !0x1f_ffff) | attr) };
        tlbi_stage2();
        return true;
    }
    let l3 = match ensure_child(l2, i2) { Some(t) => t, None => return false };
    let e = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l3) as *mut u64).add(i3)) };
    if e & VALID != 0 { return false; }
    let attr = leaf_attr(perms, cacheable) | TABLE; // page descriptor (type=1)
    unsafe { core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(l3) as *mut u64).add(i3), (hpa & ADDR_MASK) | attr) };
    tlbi_stage2();
    true
}

/// Unmap the mapping covering `gpa` (4 KiB page or 2 MiB block).
pub fn unmap(root: u64, gpa: u64) -> bool {
    if root == 0 { return false; }
    let i0 = idx(gpa, 3);
    let i1 = idx(gpa, 2);
    let i2 = idx(gpa, 1);
    let i3 = idx(gpa, 0);
    let e0 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(root) as *mut u64).add(i0)) };
    if e0 & VALID == 0 || e0 & TABLE == 0 { return false; }
    let l1 = e0 & ADDR_MASK;
    let e1 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l1) as *mut u64).add(i1)) };
    if e1 & VALID == 0 || e1 & TABLE == 0 { return false; }
    let l2 = e1 & ADDR_MASK;
    let e2 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l2) as *mut u64).add(i2)) };
    if e2 & VALID == 0 { return false; }
    if e2 & TABLE == 0 {
        // 2 MiB block leaf.
        unsafe { core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(l2) as *mut u64).add(i2), 0) };
        tlbi_stage2();
        return true;
    }
    let l3 = e2 & ADDR_MASK;
    let e3 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l3) as *mut u64).add(i3)) };
    if e3 & VALID == 0 { return false; }
    unsafe { core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(l3) as *mut u64).add(i3), 0) };
    tlbi_stage2();
    true
}

/// Walk the stage-2 table for `gpa`. Returns `(hpa, perms)` (perms use the
/// logical S2_R/S2_W/S2_X bits).
pub fn translate(root: u64, gpa: u64) -> Option<(u64, u64)> {
    if root == 0 { return None; }
    let i0 = idx(gpa, 3);
    let i1 = idx(gpa, 2);
    let i2 = idx(gpa, 1);
    let i3 = idx(gpa, 0);
    let e0 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(root) as *mut u64).add(i0)) };
    if e0 & VALID == 0 || e0 & TABLE == 0 { return None; }
    let l1 = e0 & ADDR_MASK;
    let e1 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l1) as *mut u64).add(i1)) };
    if e1 & VALID == 0 || e1 & TABLE == 0 { return None; }
    let l2 = e1 & ADDR_MASK;
    let e2 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l2) as *mut u64).add(i2)) };
    if e2 & VALID == 0 { return None; }
    if e2 & TABLE == 0 {
        // 2 MiB block leaf: base bits [47:21].
        let base = e2 & 0x0000_ffff_ffe0_0000;
        let hpa = base | (gpa & 0x1f_ffff);
        return Some((hpa, decode_perms(e2)));
    }
    let l3 = e2 & ADDR_MASK;
    let e3 = unsafe { core::ptr::read_volatile((crate::arch::aarch64::paging::pa_to_va(l3) as *mut u64).add(i3)) };
    if e3 & VALID == 0 { return None; }
    let hpa = (e3 & ADDR_MASK) | (gpa & 0xfff);
    Some((hpa, decode_perms(e3)))
}

fn decode_perms(e: u64) -> u64 {
    let mut p = S2_R;
    let s2ap = (e >> 6) & 3;
    if s2ap == 3 { p |= S2_W; }
    if e & XN == 0 { p |= S2_X; }
    p
}

/// Encode a stage-2 root as the VTTBR_EL2 value (VMID 0, 4-level walk).
pub fn vttbr(root: u64) -> u64 {
    root & ADDR_MASK
}
