//! riscv64 Sv39 page tables (3-level, 4 KiB granule, 39-bit VA). Same API as the
//! x86/aarch64 paging.rs so the shared core (object/sched/syscall) is unchanged.
//! The "space" handle is the physical address of the L2 (top) table (analogous to CR3).
//!
//! Sv39 PTE: bit0 V, bit1 R, bit2 W, bit3 X, bit4 U, bit5 G, bit7 D, bit6 A,
//! bits[53:10] PPN. A leaf has R|W|X != 0; a non-leaf (pointer) has them 0.
//! VA layout at 39 bits: [38:30]=L2 idx, [29:21]=L1 idx, [20:12]=L0 idx, [11:0]=offset.
//!
//! Kernel address-space model (ABI decision, see docs/KERNEL-ABI.md
//! "Kernel address-space layout"): riscv64 is **identity-linked**
//! (`pptr == paddr`): the kernel image is linked at physical `0x8000_0000`,
//! the direct map is the low identity map (L2[0..4], 2 MiB megapages), and
//! device MMIO (CLINT/PLIC/UART) is reached through the same identity map.
//! `PPTR_BASE` / `PPTR_TOP` below record the seL4 riscv64 constants for
//! reference; making riscv64 use seL4's high-half PPTR window is tracked as
//! the remaining issue-#46 follow-up (docs/sel4-align.md). This module is the
//! single owner of the physical<->kernel-pointer rule.
#![allow(dead_code)]

pub const PAGE: u64 = 4096;

/// seL4 `include/arch/riscv/arch/64/mode/hardware.h` constants (reference).
pub const PPTR_BASE: u64 = 0xffff_ffc0_0000_0000;
pub const PPTR_TOP: u64 = 0xffff_ffff_8000_0000;
pub const KERNEL_ELF_PADDR_BASE: u64 = 0x8000_0000;
pub const KERNEL_ELF_BASE: u64 = 0xffff_ffff_8000_0000;
pub const KDEV_BASE: u64 = 0xffff_ffff_c000_0000;

/// `ptrFromPAddr`: physical address -> kernel pointer. riscv64 currently uses
/// the identity direct map (`pptr == paddr`).
#[inline(always)]
pub const fn pa_to_va(pa: u64) -> u64 { pa }
/// `addrFromPPtr`: kernel pointer -> physical address (identity).
#[inline(always)]
pub const fn va_to_pa(va: u64) -> u64 { va }
/// `addrFromKPPtr` for a kernel-image symbol: identity layout.
#[inline(always)]
pub const fn kimg_pa(va: u64) -> u64 { va }
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
 // VMAttribute (riscv has no per-page cache attr here; ignored)
pub const PTE_NX: u64 = 1 << 63;

pub const ENTRIES: usize = 512;

// Sv39 PTE bits.
const V: u64 = 1 << 0;
const R: u64 = 1 << 1;
const W: u64 = 1 << 2;
const X: u64 = 1 << 3;
const U: u64 = 1 << 4;
const G: u64 = 1 << 5;
const A: u64 = 1 << 6;
const D: u64 = 1 << 7;

fn pte_ppn(pa: u64) -> u64 { (pa >> 12) & 0x0000_0FFF_FFFF_FFFF }

fn alloc_frame() -> Option<u64> {
    crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)
}
fn zero_table(pa: u64) { unsafe { core::ptr::write_bytes(pa as *mut u8, 0, 0x1000) } }

unsafe fn read_entry(table: u64, i: usize) -> u64 { core::ptr::read_volatile((table + (i as u64) * 8) as *const u64) }
unsafe fn write_entry(table: u64, i: usize, v: u64) { core::ptr::write_volatile((table + (i as u64) * 8) as *mut u64, v) }

/// Build the kernel identity map (first 4 GiB with 2 MiB megapage leaves) in
/// the L2 root page at `l2`, allocating one L1 table per L2 entry. Used both
/// for the boot root (`new_kernel_space`) and for VSpace roots retyped from
/// untyped (`init_vspace_root`, seL4 copyGlobalMappings equivalent).
fn build_identity_l2(l2: u64) {
    zero_table(l2);
    let mut l2i = 0usize;
    while l2i < 4 {
        let l1 = match alloc_frame() { Some(f) => f, None => break };
        zero_table(l1);
        unsafe {
            write_entry(l2, l2i, (pte_ppn(l1) << 10) | V);
            let mut i = 0usize;
            while i < 512 {
                let pa = ((l2i as u64) << 30) | ((i as u64) * 0x20_0000);
                write_entry(l1, i, (pte_ppn(pa) << 10) | V | R | W | X | A | D | G);
                i += 1;
            }
        }
        l2i += 1;
    }
}

/// Build a fresh top (L2) table mapping the qemu-virt identity window so the
/// kernel (loaded at 0x8000_0000), RAM (0x8000_0000..), and MMIO keep working after
/// Sv39 is enabled. QEMU virt places everything in [0, 0x1_0000_0000) (4 GiB): the
/// CLINT/PLIC/PCIe at low addresses, RAM at 0x8000_0000. We identity-map the first
/// 4 GiB with 2 MiB megapage leaves (L2 indices 0..3, each backed by an L1 table).
/// This covers device MMIO + the kernel image + the loader-pinned DTB at 0x8700_0000.
pub fn new_kernel_space() -> u64 {
    let l2 = alloc_frame().unwrap_or(0x8020_0000);
    let _ = crate::object::register_pagetable_page(l2, 0);
    build_identity_l2(l2);
    l2
}

/// Initialise a VSpace root page (from an untyped): build the kernel identity
/// map directly in that page (seL4 copyGlobalMappings).
pub fn init_vspace_root(base: u64) -> bool {
    if base == 0 || base & 0xfff != 0 { return false; }
    build_identity_l2(base);
    true
}

/// Walk existing tables L2->L1->L0 for `vaddr`; returns (L0 table phys, L0
/// index) or None when a table is missing or a megapage leaf blocks the walk.
unsafe fn walk_to_l0(root: u64, vaddr: u64) -> Option<(u64, usize)> {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    let e2 = read_entry(root, i2);
    if e2 & V == 0 || e2 & (R | W | X) != 0 { return None; }
    let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
    let e1 = read_entry(l1, i1);
    if e1 & V == 0 || e1 & (R | W | X) != 0 { return None; }
    let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
    Some((l0, i0))
}

/// Missing-page-table bits for a Frame_Map at `vaddr`/`size` (seL4 lookupPTSlot
/// semantics): Some(ptBitsLeft) when the leaf table path is missing, None when
/// the leaf slot is reachable.
pub fn missing_leaf_bits(root: u64, vaddr: u64, size: u64) -> Option<u64> {
    if root == 0 { return Some(30); }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return Some(30); }
        if size == 0x4000_0000 { return None; }
        if e2 & (R | W | X) != 0 { return Some(30); }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        if size == 0x20_0000 { return None; }
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return Some(21); }
        if e1 & (R | W | X) != 0 { return Some(21); }
        None
    }
}

/// Missing parent bits for PageTableMap at `level` (1=L1 in root, 2=L0 in L1).
pub fn table_parent_missing_bits(root: u64, level: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return Some(30); }
    if level <= 1 { return None; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return Some(30); }
        if e2 & (R | W | X) != 0 { return Some(30); }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return Some(21); }
        None
    }
}

/// Map a huge Frame of `size` bytes (4096, 2 MiB, 1 GiB) at `vaddr` -> `paddr`
/// with an L1 megapage leaf or L2 gigapage leaf when the target slot is empty.
/// Returns true on success. (seL4 Page_Map for a large frame object.)
pub fn map_page_size(pml4: u64, vaddr: u64, paddr: u64, flags: u64, size: u64) -> bool {
    if size == PAGE {
        return map_page(pml4, vaddr, paddr, flags);
    }
    if size != 0x20_0000 && size != 0x4000_0000 { return false; }
    if vaddr & (size - 1) != 0 || paddr & (size - 1) != 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let d = (pte_ppn(paddr) << 10) | leaf_flags(flags);
        if size == 0x4000_0000 {
            let e2 = read_entry(pml4, i2);
            if e2 & V != 0 { return false; }
            write_entry(pml4, i2, d);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let e2 = read_entry(pml4, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V != 0 { return false; }
        write_entry(l1, i1, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Size in bytes of the leaf mapping covering `vaddr` (4096 / 2 MiB / 1 GiB), 0 if none.
pub fn probe_mapped_size(pml4: u64, vaddr: u64) -> u64 {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(pml4, i2);
        if e2 & V == 0 { return 0; }
        if e2 & (R | W | X) != 0 { return 0x4000_0000; }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return 0; }
        if e1 & (R | W | X) != 0 { return 0x20_0000; }
        let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e0 = read_entry(l0, i0);
        if e0 & V == 0 { return 0; }
        PAGE
    }
}

/// Build a leaf PTE: R always set for data pages, W only when requested, X only
/// when PTE_NX is NOT requested (no implicit executability).
#[inline]
fn leaf_flags(flags: u64) -> u64 {
    let mut d = V | R | A | D;
    if flags & PTE_USER != 0 { d |= U; }
    if flags & PTE_WRITE != 0 { d |= W; }
    if flags & PTE_NX == 0 { d |= X; }
    d
}

/// Map a 4 KiB page using existing page tables only (seL4 explicit PageTable
/// model: never allocates intermediate tables). Returns false if a table is
/// missing or a megapage leaf blocks the walk.
pub fn map_page(pml4: u64, vaddr: u64, paddr: u64, flags: u64) -> bool {
    unsafe {
        let Some((l0, i0)) = walk_to_l0(pml4, vaddr) else { return false };
        let d = (pte_ppn(paddr) << 10) | leaf_flags(flags);
        write_entry(l0, i0, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Kernel-internal / boot mapping: allocate any missing intermediate tables
/// from the kernel page-table allocator (never used by Page_Map).
pub fn map_page_alloc(pml4: u64, vaddr: u64, paddr: u64, flags: u64) {
    unsafe {
        let i2 = ((vaddr >> 30) & 0x1ff) as usize;
        let i1 = ((vaddr >> 21) & 0x1ff) as usize;
        let i0 = ((vaddr >> 12) & 0x1ff) as usize;
        let e2 = read_entry(pml4, i2);
        if e2 & V != 0 && e2 & (R | W | X) != 0 { return; }
        let l1 = if e2 & V != 0 { ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12 } else {
            let Some(t) = alloc_frame() else { return };
            zero_table(t);
            write_entry(pml4, i2, (pte_ppn(t) << 10) | V);
            t
        };
        let e1 = read_entry(l1, i1);
        if e1 & V != 0 && e1 & (R | W | X) != 0 { return; }
        let l0 = if e1 & V != 0 { ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12 } else {
            let Some(t) = alloc_frame() else { return };
            zero_table(t);
            write_entry(l1, i1, (pte_ppn(t) << 10) | V);
            t
        };
        let d = (pte_ppn(paddr) << 10) | leaf_flags(flags);
        write_entry(l0, i0, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
    }
}

/// Unmap every leaf whose physical backing overlaps `[frame, frame+size)`.
/// Returns the number of leaf mappings cleared.
pub fn unmap_frame_sized(pml4: u64, frame: u64, size: u64) -> usize {
    let sz = if size < PAGE { PAGE } else { size };
    let lo = frame & !0xfff;
    let hi = lo + sz;
    let mut cleared = 0usize;
    unsafe {
        for i2 in 0..256usize {
            if i2 < 4 { continue; }
            let e2 = read_entry(pml4, i2);
            if e2 & V == 0 { continue; }
            if e2 & (R | W | X) != 0 {
                let base = (((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) & !0x3fff_ffff;
                if lo < base + 0x4000_0000 && hi > base { write_entry(pml4, i2, 0); cleared += 1; }
                continue;
            }
            let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
            for i1 in 0..ENTRIES {
                let e1 = read_entry(l1, i1);
                if e1 & V == 0 { continue; }
                if e1 & (R | W | X) != 0 {
                    let base = (((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) & !0x1f_ffff;
                    if lo < base + 0x20_0000 && hi > base { write_entry(l1, i1, 0); cleared += 1; }
                    continue;
                }
                let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
                for i0 in 0..ENTRIES {
                    let e0 = read_entry(l0, i0);
                    if e0 & V == 0 { continue; }
                    let base = ((e0 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
                    if base >= lo && base < hi { write_entry(l0, i0, 0); cleared += 1; }
                }
            }
        }
        if cleared > 0 { core::arch::asm!("sfence.vma", options(nomem, nostack)); }
    }
    cleared
}

/// Explicitly split the huge leaf covering `vaddr` one level (2 MiB -> 512 x
/// 4 KiB pages, 1 GiB -> 512 x 2 MiB leaves), preserving backing and
/// permissions. Returns false when no huge leaf covers `vaddr`.
pub fn split_huge(root: u64, vaddr: u64) -> bool {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return false; }
        const PERM: u64 = R | W | X | U | G | A | D;
        if e2 & (R | W | X) != 0 {
            // 1 GiB gigapage -> L1 table of 512 x 2 MiB leaves.
            let base = (((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) & !0x3fff_ffff;
            let perm = e2 & PERM;
            let l1 = match alloc_frame() { Some(t) => t, None => return false };
            zero_table(l1);
            for i in 0..ENTRIES {
                let pa = base + (i as u64) * 0x20_0000;
                write_entry(l1, i, (pte_ppn(pa) << 10) | V | perm);
            }
            write_entry(root, i2, (pte_ppn(l1) << 10) | V);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 || e1 & (R | W | X) == 0 { return false; }
        // 2 MiB megapage -> L0 table of 512 x 4 KiB leaves.
        let base = (((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) & !0x1f_ffff;
        let perm = e1 & PERM;
        let l0 = match alloc_frame() { Some(t) => t, None => return false };
        zero_table(l0);
        for i in 0..ENTRIES {
            let pa = base + (i as u64) * PAGE;
            write_entry(l0, i, (pte_ppn(pa) << 10) | V | perm);
        }
        write_entry(l1, i1, (pte_ppn(l0) << 10) | V);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Physical address of a USER-accessible mapping for `vaddr` (with offset), or
/// None if unmapped, supervisor-only, or (when `write`) read-only.
pub fn probe_user_paddr(root: u64, vaddr: u64, write: bool) -> Option<u64> {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return None; }
        let d = if e2 & (R | W | X) != 0 { e2 } else {
            let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
            let e1 = read_entry(l1, i1);
            if e1 & V == 0 { return None; }
            if e1 & (R | W | X) != 0 { e1 } else {
                let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
                let e0 = read_entry(l0, i0);
                if e0 & V == 0 { return None; }
                e0
            }
        };
        if d & U == 0 { return None; }
        if write && d & W == 0 { return None; }
        translate(root, vaddr)
    }
}

pub fn map_identity_range(pml4: u64, from: u64, to: u64) {
    let mut a = from & !0xfff;
    while a < to { map_page_alloc(pml4, a, a, PTE_PRESENT | PTE_WRITE); a += PAGE; }
}
pub fn map_mmio(pml4: u64, paddr: u64) { map_page_alloc(pml4, paddr, paddr, PTE_PRESENT | PTE_WRITE); }
/// Map a device MMIO page with explicit write permission (DEVICE_MAP must not
/// make a read-only Device cap writable).
pub fn map_mmio_user_rw(pml4: u64, vaddr: u64, paddr: u64, write: bool) -> bool { map_device_user_rw(pml4, vaddr, paddr, write) }

/// Clear every Sv39 leaf PTE in `pml4` that maps `frame` (L2->L1->L0 walk).
/// Returns the number of mappings cleared. Needed so destroying a SharedRegion
/// (e.g. a per-read SharedBuffer in concurrent fs clients) does not leave a
/// stale user PTE pointing at freed/reused memory and so its VA slot can be
/// safely recycled.
pub fn unmap_frame(pml4: u64, frame: u64) -> usize {
    let want = pte_ppn(frame & !0xfff);
    let fbytes = frame & !0xfff;
    let mut cleared = 0usize;
    unsafe {
        for i2 in 0..256usize {
            // L2[0..4] is the kernel identity map (low 4 GiB); user VAs live
            // above that (0x20_0000_0000 => i2 = 128).
            if i2 < 4 { continue; }
            let e2 = read_entry(pml4, i2);
            if e2 & V == 0 { continue; }
            if e2 & (R | W | X) != 0 {
                // 1 GiB gigapage leaf: match if it covers `frame`.
                let base = (((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) & !0x3fff_ffff;
                if fbytes >= base && fbytes < base + 0x4000_0000 {
                    write_entry(pml4, i2, 0);
                    cleared += 1;
                }
                continue;
            }
            let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
            for i1 in 0..ENTRIES {
                let e1 = read_entry(l1, i1);
                if e1 & V == 0 { continue; }
                if e1 & (R | W | X) != 0 {
                    // 2 MiB megapage leaf: match if it covers `frame`.
                    let base = (((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) & !0x1f_ffff;
                    if fbytes >= base && fbytes < base + 0x20_0000 {
                        write_entry(l1, i1, 0);
                        cleared += 1;
                    }
                    continue;
                }
                let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
                for i0 in 0..ENTRIES {
                    let e0 = read_entry(l0, i0);
                    if e0 & V == 0 { continue; }
                    if ((e0 >> 10) & 0x0000_0FFF_FFFF_FFFF) == want {
                        write_entry(l0, i0, 0);
                        cleared += 1;
                    }
                }
            }
        }
        if cleared > 0 {
            core::arch::asm!("sfence.vma", options(nomem, nostack));
        }
    }
    cleared
}

/// The "CR3" handle: physical address of the L2 top table. Read satp (PPN<<12).
pub fn read_cr3() -> u64 {
    let s: u64;
    unsafe { core::arch::asm!("csrr {}, satp", out(reg) s, options(nomem, nostack)); }
    (s & 0x0FFF_FFFF_FFFF) << 12
}
pub unsafe fn load_cr3(pml4: u64) {
    // satp = MODE(8=Sv39)<<60 | ASID<<44 | PPN. ASID 0; PPU = pml4>>12.
    let satp = (8u64 << 60) | ((pml4 >> 12) & 0x0FFF_FFFF_FFFF);
    core::arch::asm!("csrw satp, {}", "sfence.vma", in(reg) satp, options(nomem, nostack));
}
pub fn cr3_value(pml4: u64, _pcid: u16) -> u64 { pml4 }
/// Install `child_pa` into the parent table at `level` (1=L1 in L2 root,
/// 2=L0 in L1) for `vaddr`; parent tables must exist and the slot be empty.
pub fn attach_table(root: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 || child_pa & 0xfff != 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        if level == 1 {
            if read_entry(root, i2) & V != 0 { return false; }
            write_entry(root, i2, (pte_ppn(child_pa) << 10) | V);
            return true;
        }
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        if level == 2 {
            if read_entry(l1, i1) & V != 0 { return false; }
            write_entry(l1, i1, (pte_ppn(child_pa) << 10) | V);
            return true;
        }
        false
    }
}

/// seL4 `RISCVPageTableMap`: install `child_pa` at whatever level
/// `lookupPTSlot` chooses for `vaddr` (L1 table in the root, or L0 table in an
/// existing L1). Returns the installed level (1 or 2), or None if the target
/// slot is already occupied or a leaf blocks the walk.
pub fn attach_table_auto(root: u64, vaddr: u64, child_pa: u64) -> Option<u64> {
    if root == 0 || child_pa == 0 || child_pa & 0xfff != 0 { return None; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 {
            write_entry(root, i2, (pte_ppn(child_pa) << 10) | V);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return Some(1);
        }
        if e2 & (R | W | X) != 0 { return None; } // 1 GiB leaf blocks the walk
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        if read_entry(l1, i1) & V != 0 { return None; }
        write_entry(l1, i1, (pte_ppn(child_pa) << 10) | V);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        Some(2)
    }
}

/// Remove PageTable page `child_pa` from wherever it is installed under the
/// riscv Sv39 root for `vaddr` (L1 in root or L0 in an L1 table).
pub fn detach_table_auto(root: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e = read_entry(l1, i1);
        if e & V == 0 || e & (R | W | X) != 0 || (((e >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) != child_pa { return false; }
        write_entry(l1, i1, 0);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Remove PageTable page `child_pa` from its parent at `level`/`vaddr`.
pub fn detach_table(root: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        if level == 1 {
            let e = read_entry(root, i2);
            if e & V == 0 || e & (R | W | X) != 0 || (((e >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) != child_pa { return false; }
            write_entry(root, i2, 0);
        } else {
            let e2 = read_entry(root, i2);
            if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
            let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
            if level == 2 {
                let e = read_entry(l1, i1);
                if e & V == 0 || e & (R | W | X) != 0 || (((e >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) != child_pa { return false; }
                write_entry(l1, i1, 0);
            } else { return false; }
        }
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Physical address of the page-table page at `level` (0=L2 root, 1=L1,
/// 2=L0) covering `vaddr`, or None when absent / a megapage leaf stops it.
pub fn pt_table_at(root: u64, level: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return None; }
    if level == 0 { return Some(root); }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return None; }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        if level == 1 { return Some(l1); }
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 || e1 & (R | W | X) != 0 { return None; }
        Some(((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12)
    }
}

/// Free the Sv39 page-table tree of a dying VSpace (L2 root, L1/L0 tables).
/// L2[0..4] is the shared global kernel identity map and is never freed here.
/// Leaf frames are owned by Frame/SharedPage/SharedRegion/Untyped objects and
/// are never freed here (seL4: VSpace does not own mapped frames).
pub fn free_user_space(pml4: u64) {
    if pml4 == 0 { return; }
    // Issue #39: snapshot once per teardown (O(entries log entries)).
    let untyped_pt = crate::object::UntypedPageIndex::build();
    unsafe {
        for i2 in 4..256usize {
            let e2 = read_entry(pml4, i2);
            if e2 & V == 0 || e2 & (R | W | X) != 0 { continue; }
            let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
            for i1 in 0..ENTRIES {
                let e1 = read_entry(l1, i1);
                if e1 & V == 0 || e1 & (R | W | X) != 0 { continue; }
                let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
                if !untyped_pt.contains(l0) {
                    crate::object::forget_pagetable_page(l0);
                    crate::pmm::free_meta_or_frame(l0);
                }
            }
            if !untyped_pt.contains(l1) {
                crate::object::forget_pagetable_page(l1);
                crate::pmm::free_meta_or_frame(l1);
            }
        }
        // Only free the root page when it is a kernel-allocated VSpace root
        // (create(VSpace) / new_kernel_space); retyped untyped roots are owned
        // by their untyped, not the PMM. Mirrors x86_64/aarch64.
        if !untyped_pt.contains(pml4) && !crate::pmm::in_boot_untyped(pml4) {
            crate::object::forget_pagetable_page(pml4);
            crate::pmm::free_meta_or_frame(pml4);
        }
    }
}

pub fn unmap_va(root: u64, vaddr: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
        // Huge/leaf at L2 (1 GiB) or L1 (2 MiB) takes precedence over lower levels.
        let i2 = ((va >> 30) & 0x1ff) as usize;
        let i1 = ((va >> 21) & 0x1ff) as usize;
        let i0 = ((va >> 12) & 0x1ff) as usize;
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return false; }
        if e2 & (R | W | X) != 0 {
            write_entry(root, i2, 0);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return false; }
        if e1 & (R | W | X) != 0 {
            write_entry(l1, i1, 0);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e = read_entry(l0, i0);
        if e & V == 0 { return false; }
        write_entry(l0, i0, 0);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

pub fn protect_va(root: u64, vaddr: u64, flags: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
        let i2 = ((va >> 30) & 0x1ff) as usize;
        let i1 = ((va >> 21) & 0x1ff) as usize;
        let i0 = ((va >> 12) & 0x1ff) as usize;
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return false; }
        if e2 & (R | W | X) != 0 {
            let mut d = e2 & !(W | U | X | R);
            d |= leaf_flags(flags);
            write_entry(root, i2, d);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return false; }
        if e1 & (R | W | X) != 0 {
            let mut d = e1 & !(W | U | X | R);
            d |= leaf_flags(flags);
            write_entry(l1, i1, d);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e = read_entry(l0, i0);
        if e & V == 0 { return false; }
        // Sv39 PTE: bit1=R bit2=W bit3=X bit4=U. A leaf needs R|W or X.
        let mut d = e & !(W | U | X | R);
        d |= leaf_flags(flags);
        write_entry(l0, i0, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Map a user page (U-mode) at `vaddr`->`paddr`, normal RWX.
pub fn map_user_low(root: u64, vaddr: u64, paddr: u64) -> Option<()> {
    map_page_alloc(root, vaddr, paddr, PTE_PRESENT | PTE_USER);
    Some(())
}

/// Map a user (U-mode) page with explicit write/execute permissions (W^X).
/// `exec=false` leaves X clear so EL0 can read/write but not execute it.
pub fn map_user_ex(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool) -> Option<()> {
    let mut flags = PTE_PRESENT | PTE_USER;
    if write { flags |= PTE_WRITE; }
    if !exec { flags |= PTE_NX; }
    map_page_alloc(root, vaddr, paddr, flags);
    Some(())
}

/// Enable Sv39 paging: build a fresh root (1 GiB identity), install satp, sfence.
/// Shared Sv39 root (set by the BSP in `mmu_on`); AP harts load the same satp.
pub static KERNEL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn mmu_on() {
    let root = new_kernel_space();
    KERNEL_ROOT.store(root, core::sync::atomic::Ordering::SeqCst);
    unsafe { load_cr3(root); }
}

/// Map a device MMIO page into a user space with explicit write permission.
pub fn map_device_user_rw(pml4: u64, vaddr: u64, paddr: u64, write: bool) -> bool {
    map_device_user_attrs(pml4, vaddr, paddr, write, false, 0)
}

/// seL4 riscv `makeUserPTE` for device frames: VMAttributes has only the
/// ExecuteNever bit (bit0); device pages are non-executable by default and
/// carry the device (non-cached) mapping.
pub fn map_device_user_attrs(pml4: u64, vaddr: u64, paddr: u64, write: bool, exec: bool, attrs: u64) -> bool {
    let exec = exec && attrs & crate::abi::vm_attr::EXECUTE_NEVER == 0;
    map_user_ex(pml4, vaddr, paddr, write, exec).is_some()
}

/// Translate a user virtual address to a physical address by walking Sv39 `root`.
/// Used to read user pointers from M-mode (which does not translate addresses).
/// Walk Sv39 page tables and return the *page base* physical address for `vaddr`
/// (no in-page offset). Callers add `vaddr & 0xfff` (a 4 KiB leaf and a 2 MiB
/// megapage share the same low 12 bits of offset).
pub fn translate(root: u64, vaddr: u64) -> Option<u64> {
    // Returns the FULL physical address (page base | correct in-page offset) so
    // callers never add an offset themselves (a 4K leaf, 2MiB and 1GiB megapages
    // all fold their own sub-page offset here — no double-offset possible).
    unsafe {
        let i2 = ((vaddr >> 30) & 0x1ff) as usize;
        let i1 = ((vaddr >> 21) & 0x1ff) as usize;
        let i0 = ((vaddr >> 12) & 0x1ff) as usize;
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return None; }
        if e2 & (R|W|X) != 0 {
            // 1 GiB gigapage
            return Some((((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) | (vaddr & 0x3fff_ffff));
        }
        let l1 = ((e2 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return None; }
        if e1 & (R|W|X) != 0 {
            // 2 MiB megapage
            return Some((((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) | (vaddr & 0x1f_ffff));
        }
        let l0 = ((e1 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12;
        let e0 = read_entry(l0, i0);
        if e0 & V == 0 { return None; }
        Some((((e0 >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12) | (vaddr & 0xfff))
    }
}

/// Full physical address (page base + low-12-bit offset) for `vaddr` in `root`.
/// For cross-address-space supervisor access (SYS_SUP_READMEM/WRITEMEM).
pub fn probe_paddr(root: u64, vaddr: u64) -> Option<u64> {
    translate(root, vaddr)
}
