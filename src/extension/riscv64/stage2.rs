//! riscv64 G-stage translation (hgatp, Sv39x4) — the riscv64 analogue of the
//! x86 EPT / aarch64 stage-2 object. A 3-level 4 KiB-granule table maps
//! guest-physical addresses (GPA) to host-physical addresses (HPA) for a Vcpu
//! running in VS-mode.
//!
//! Sv39x4 layout (privileged spec §10.5): the root table has 2048 entries
//! (16 KiB, 16 KiB-aligned) indexed by GPA[40:30]; L1 by GPA[29:21]; L0 by
//! GPA[20:12]. A leaf PTE has V=1 and R/W/X != 0 (or a 2 MiB megapage leaf at
//! L1); PPN is bits [53:10] (44-bit physical page number). G-stage PTEs ignore
//! U and use A/D set (hardware A/D update is not relied on).
//!
//! hgatp: MODE=8 (Sv39x4) at bits [63:60], VMID at [57:44], PPN of the root
//! table at [43:0] (must be 16 KiB aligned: PPN[1:0] = 0).
#![allow(dead_code)]

use crate::pmm;

pub const S2_R: u64 = 1 << 0;
pub const S2_W: u64 = 1 << 1;
pub const S2_X: u64 = 1 << 2;

const V: u64 = 1 << 0;
const R: u64 = 1 << 1;
const W: u64 = 1 << 2;
const X: u64 = 1 << 3;
const A: u64 = 1 << 6;
const D: u64 = 1 << 7;
const PPN_MASK: u64 = 0x0000_0fff_ffff_ffff;

#[inline]
fn pte_ppn(pa: u64) -> u64 { (pa >> 12) & PPN_MASK }
#[inline]
fn ppn_pa(e: u64) -> u64 { ((e >> 10) & PPN_MASK) << 12 }

/// Allocate a zeroed 16 KiB Sv39x4 root table (4 contiguous, 16 KiB-aligned
/// frames). Returns its physical address.
pub fn create_root() -> Option<u64> {
    let base = pmm::alloc_contiguous_aligned(4, 0x4000)?;
    unsafe { core::ptr::write_bytes(crate::arch::riscv64::paging::pa_to_va(base) as *mut u8, 0, 4 * pmm::FRAME_SIZE) };
    Some(base)
}

/// Invalidate all G-stage TLB entries (`hfence.gvma`). The RV64 toolchain
/// target used here does not enable the H extension for the mnemonic, so emit
/// the instruction encoding (hfence.gvma x0, x0 = 0x62000073) directly. This
/// module is only used by the (currently unreachable) riscv VCPU path.
pub fn tlbi_stage2() {
    unsafe { core::arch::asm!(".word 0x62000073", options(nomem, nostack)); }
}

pub fn destroy_root_children(root: u64) {
    tlbi_stage2();
    if root == 0 { return; }
    // Root: 2048 entries over 4 frames.
    for i in 0..2048usize {
        let e = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(root) as *mut u64).add(i)) };
        if e & V == 0 || e & (R | W | X) != 0 { continue; }
        let l1 = ppn_pa(e);
        if l1 != 0 { free_level(l1, 1); }
    }
}

pub fn destroy_root(root: u64) {
    destroy_root_children(root);
    if root == 0 { return; }
    for p in 0..4u64 {
        pmm::free_frame(root + p * pmm::FRAME_SIZE as u64);
    }
}

fn free_level(table: u64, level: u32) {
    if level > 0 {
        for i in 0..512usize {
            let e = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(table) as *mut u64).add(i)) };
            if e & V == 0 || e & (R | W | X) != 0 { continue; }
            let child = ppn_pa(e);
            if child != 0 { free_level(child, level - 1); }
        }
    }
    pmm::free_frame(table);
}

fn alloc_table() -> Option<u64> {
    let f = pmm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(crate::arch::riscv64::paging::pa_to_va(f) as *mut u8, 0, pmm::FRAME_SIZE) };
    Some(f)
}

fn ensure_child(table: u64, i: usize) -> Option<u64> {
    let e = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(table) as *mut u64).add(i)) };
    if e & V != 0 {
        // A valid leaf (megapage: R|W|X set) blocks the walk: never overwrite
        // it with a new lower-level table (same rule as x86 EPT / aarch64
        // stage-2; seL4 Page_Map reports a conflict).
        if e & (R | W | X) != 0 { return None; }
        let pa = ppn_pa(e);
        if pa != 0 { return Some(pa); }
    }
    let child = alloc_table()?;
    unsafe { core::ptr::write_volatile((crate::arch::riscv64::paging::pa_to_va(table) as *mut u64).add(i), (pte_ppn(child) << 10) | V) };
    Some(child)
}

fn leaf_flags(perms: u64) -> u64 {
    let mut f = V | A | D;
    if perms & S2_R != 0 { f |= R; }
    if perms & S2_W != 0 { f |= W; }
    if perms & S2_X != 0 { f |= X; }
    if perms & (R | W | X) == 0 { f |= R; }
    f
}

/// Map GPA `[gpa, gpa+size)` -> HPA `[hpa, hpa+size)` (4 KiB page or 2 MiB
/// megapage, `perms` = S2_R/S2_W/S2_X). Refuses conflicts and misalignment.
pub fn map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    if root == 0 || (size != 0x1000 && size != 0x20_0000) { return false; }
    if gpa & (size - 1) != 0 || hpa & (size - 1) != 0 { return false; }
    if gpa >> 41 != 0 || hpa >> 56 != 0 { return false; }
    let i2 = ((gpa >> 30) & 0x7ff) as usize; // 2048-entry root
    let i1 = ((gpa >> 21) & 0x1ff) as usize;
    let i0 = ((gpa >> 12) & 0x1ff) as usize;
    let l1 = match ensure_child(root, i2) { Some(t) => t, None => return false };
    if size == 0x20_0000 {
        let e = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(l1) as *mut u64).add(i1)) };
        if e & V != 0 { return false; }
        let f = leaf_flags(perms);
        unsafe { core::ptr::write_volatile((crate::arch::riscv64::paging::pa_to_va(l1) as *mut u64).add(i1), (pte_ppn(hpa) << 10) | f) };
        tlbi_stage2();
        return true;
    }
    let l0 = match ensure_child(l1, i1) { Some(t) => t, None => return false };
    let e = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(l0) as *mut u64).add(i0)) };
    if e & V != 0 { return false; }
    let f = leaf_flags(perms);
    unsafe { core::ptr::write_volatile((crate::arch::riscv64::paging::pa_to_va(l0) as *mut u64).add(i0), (pte_ppn(hpa) << 10) | f) };
    tlbi_stage2();
    true
}

/// Unmap the mapping covering `gpa` (4 KiB page or 2 MiB megapage).
pub fn unmap(root: u64, gpa: u64) -> bool {
    if root == 0 { return false; }
    let i2 = ((gpa >> 30) & 0x7ff) as usize;
    let i1 = ((gpa >> 21) & 0x1ff) as usize;
    let i0 = ((gpa >> 12) & 0x1ff) as usize;
    let e2 = unsafe { core::ptr::read_volatile((root as *mut u64).add(i2)) };
    if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
    let l1 = ppn_pa(e2);
    let e1 = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(l1) as *mut u64).add(i1)) };
    if e1 & V == 0 { return false; }
    if e1 & (R | W | X) != 0 {
        unsafe { core::ptr::write_volatile((crate::arch::riscv64::paging::pa_to_va(l1) as *mut u64).add(i1), 0) };
        tlbi_stage2();
        return true;
    }
    let l0 = ppn_pa(e1);
    let e0 = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(l0) as *mut u64).add(i0)) };
    if e0 & V == 0 { return false; }
    unsafe { core::ptr::write_volatile((crate::arch::riscv64::paging::pa_to_va(l0) as *mut u64).add(i0), 0) };
    tlbi_stage2();
    true
}

/// Walk the G-stage table for `gpa`. Returns `(hpa, perms)`.
pub fn translate(root: u64, gpa: u64) -> Option<(u64, u64)> {
    if root == 0 { return None; }
    let i2 = ((gpa >> 30) & 0x7ff) as usize;
    let i1 = ((gpa >> 21) & 0x1ff) as usize;
    let i0 = ((gpa >> 12) & 0x1ff) as usize;
    let e2 = unsafe { core::ptr::read_volatile((root as *mut u64).add(i2)) };
    if e2 & V == 0 || e2 & (R | W | X) != 0 { return None; }
    let l1 = ppn_pa(e2);
    let e1 = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(l1) as *mut u64).add(i1)) };
    if e1 & V == 0 { return None; }
    if e1 & (R | W | X) != 0 {
        let base = ppn_pa(e1) & !0x1f_ffff;
        return Some((base | (gpa & 0x1f_ffff), decode_perms(e1)));
    }
    let l0 = ppn_pa(e1);
    let e0 = unsafe { core::ptr::read_volatile((crate::arch::riscv64::paging::pa_to_va(l0) as *mut u64).add(i0)) };
    if e0 & V == 0 { return None; }
    Some(((ppn_pa(e0) & !0xfff) | (gpa & 0xfff), decode_perms(e0)))
}

fn decode_perms(e: u64) -> u64 {
    let mut p = 0u64;
    if e & R != 0 { p |= S2_R; }
    if e & W != 0 { p |= S2_W; }
    if e & X != 0 { p |= S2_X; }
    p
}

/// Encode a G-stage root as the hgatp value (MODE=Sv39x4, VMID 0).
pub fn hgatp(root: u64) -> u64 {
    (8u64 << 60) | pte_ppn(root)
}
