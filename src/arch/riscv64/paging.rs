//! riscv64 Sv39 page tables (3-level, 4 KiB granule, 39-bit VA). Same API as the
//! x86/aarch64 paging.rs so the shared core (object/sched/syscall) is unchanged.
//! The "space" handle (root) is the kernel pointer (pptr) of the L2 (top) table
//! (seL4 vspace_root_t*); hardware registers (satp/PTE PPN fields) carry physical
//! addresses converted at the boundary.
//!
//! Sv39 PTE: bit0 V, bit1 R, bit2 W, bit3 X, bit4 U, bit5 G, bit7 D, bit6 A,
//! bits[53:10] PPN. A leaf has R|W|X != 0; a non-leaf (pointer) has them 0.
//! VA layout at 39 bits: [38:30]=L2 idx, [29:21]=L1 idx, [20:12]=L0 idx, [11:0]=offset.
//!
//! Kernel address-space model (seL4 `include/arch/riscv/arch/64/mode/hardware.h`):
//!   * `PPTR_BASE = 0xffffffc000000000` direct map: L2[256..510] are 1 GiB
//!     leaves (`pa_to_va(pa) = PPTR_BASE + pa`);
//!   * `KERNEL_ELF_BASE = PPTR_TOP = 0xffffffff80000000` (L2[510]) and
//!     `PPTR_BASE + KERNEL_ELF_PADDR_BASE` (L2[258]) alias the same 2 MiB L1
//!     table covering physical `0x8000_0000..0xc000_0000`;
//!   * `KDEV_BASE = 0xffffffffc0000000` (L2[511]) is the kernel device window;
//!   * every VSpace root contains the user half (L2[0..256]) and a copy of the
//!     shared kernel half (L2[256..512]; seL4 `copyGlobalMappings`), since Sv39
//!     has a single `satp` root.
//! This module is the single owner of the physical<->kernel-pointer rule.
#![allow(dead_code)]

pub const PAGE: u64 = 4096;

/// seL4 `include/arch/riscv/arch/64/mode/hardware.h` constants.
pub const PPTR_BASE: u64 = 0xffff_ffc0_0000_0000;
pub const PPTR_TOP: u64 = 0xffff_ffff_8000_0000;
pub const KERNEL_ELF_PADDR_BASE: u64 = 0x8000_0000;
pub const KERNEL_ELF_BASE: u64 = 0xffff_ffff_8000_0000;
pub const KDEV_BASE: u64 = 0xffff_ffff_c000_0000;

/// `ptrFromPAddr`: physical address -> kernel direct-map pointer.
#[inline(always)]
pub const fn pa_to_va(pa: u64) -> u64 { PPTR_BASE.wrapping_add(pa) }
/// `addrFromPPtr`: kernel pointer -> physical address. Kernel-image pointers
/// (`KERNEL_ELF_BASE..KDEV_BASE`) use the image offset; everything else in the
/// high half lives in the direct map; low addresses map to themselves.
#[inline(always)]
pub const fn va_to_pa(va: u64) -> u64 {
    if va >= KERNEL_ELF_BASE && va < KDEV_BASE {
        KERNEL_ELF_PADDR_BASE.wrapping_add(va - KERNEL_ELF_BASE)
    } else if va >= PPTR_BASE {
        va.wrapping_sub(PPTR_BASE)
    } else {
        va
    }
}
/// `addrFromKPPtr` for a kernel-image symbol (linked at KERNEL_ELF_BASE).
#[inline(always)]
pub const fn kimg_pa(va: u64) -> u64 {
    KERNEL_ELF_PADDR_BASE.wrapping_add(va.wrapping_sub(KERNEL_ELF_BASE))
}
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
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
const PPN_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;

fn pte_ppn(pa: u64) -> u64 { (pa >> 12) & PPN_MASK }
#[inline(always)]
fn entry_pa(e: u64) -> u64 { ((e >> 10) & PPN_MASK) << 12 }
#[inline(always)]
fn entry_pptr(e: u64) -> u64 { pa_to_va(entry_pa(e)) }

/// Allocate a zeroed table page and return its kernel pointer (pptr).
fn alloc_table() -> Option<u64> {
    let pa = crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)?;
    let p = pa_to_va(pa);
    unsafe { core::ptr::write_bytes(p as *mut u8, 0, 0x1000) };
    Some(p)
}
fn zero_table(pptr: u64) { unsafe { core::ptr::write_bytes(pptr as *mut u8, 0, 0x1000) } }

/// Table entry helpers: `table` is a kernel pointer (pptr); entries hold
/// physical addresses (hardware format).
unsafe fn read_entry(table: u64, i: usize) -> u64 { core::ptr::read_volatile((table + (i as u64) * 8) as *const u64) }
unsafe fn write_entry(table: u64, i: usize, v: u64) { core::ptr::write_volatile((table + (i as u64) * 8) as *mut u64, v) }

/// Shared Sv39 root (set by the BSP at boot from satp); APs load the same satp.
pub static KERNEL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The shared kernel root (pptr). Falls back to decoding satp if not recorded.
pub fn kernel_root() -> u64 {
    let r = KERNEL_ROOT.load(core::sync::atomic::Ordering::SeqCst);
    if r != 0 { return r; }
    let s: u64;
    unsafe { core::arch::asm!("csrr {}, satp", out(reg) s, options(nomem, nostack)); }
    pa_to_va((s & PPN_MASK) << 12)
}

/// Copy the shared kernel half (L2[256..512]) from the kernel root into the
/// user root `root` (seL4 `copyGlobalMappings`). The user half is left as-is.
fn copy_kernel_half(root: u64) {
    let k = kernel_root();
    if k == 0 || k == root { return; }
    unsafe {
        for i in 256..512usize {
            write_entry(root, i, read_entry(k, i));
        }
    }
}

/// A new user VSpace root (pptr): zeroed L2 page with the kernel half copied.
pub fn new_kernel_space() -> u64 {
    let root = alloc_table().unwrap_or_else(|| pa_to_va(0x8020_0000));
    copy_kernel_half(root);
    root
}

/// Initialise a VSpace root page (from an untyped, pptr): the untyped memory
/// was zeroed by Untyped_Retype; only the shared kernel half is installed.
pub fn init_vspace_root(base: u64) -> bool {
    if base == 0 || base & 0xfff != 0 { return false; }
    let k = kernel_root();
    if base == k { return true; }
    copy_kernel_half(base);
    true
}

/// Walk existing tables L2->L1->L0 for `vaddr`; returns (L0 pptr, L0 index).
unsafe fn walk_to_l0(root: u64, vaddr: u64) -> Option<(u64, usize)> {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    let e2 = read_entry(root, i2);
    if e2 & V == 0 || e2 & (R | W | X) != 0 { return None; }
    let l1 = entry_pptr(e2);
    let e1 = read_entry(l1, i1);
    if e1 & V == 0 || e1 & (R | W | X) != 0 { return None; }
    let l0 = entry_pptr(e1);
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
        let l1 = entry_pptr(e2);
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
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return Some(21); }
        None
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

/// Map a huge Frame of `size` bytes (4096, 2 MiB, 1 GiB) at `vaddr` -> `paddr`
/// with an L1 megapage leaf or L2 gigapage leaf when the target slot is empty.
pub fn map_page_size(root: u64, vaddr: u64, paddr: u64, flags: u64, size: u64) -> bool {
    if size == PAGE {
        return map_page(root, vaddr, paddr, flags);
    }
    if size != 0x20_0000 && size != 0x4000_0000 { return false; }
    if vaddr & (size - 1) != 0 || paddr & (size - 1) != 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let d = (pte_ppn(paddr) << 10) | leaf_flags(flags);
        if size == 0x4000_0000 {
            let e2 = read_entry(root, i2);
            if e2 & V != 0 { return false; }
            write_entry(root, i2, d);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V != 0 { return false; }
        write_entry(l1, i1, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Size in bytes of the leaf mapping covering `vaddr` (4096 / 2 MiB / 1 GiB), 0 if none.
pub fn probe_mapped_size(root: u64, vaddr: u64) -> u64 {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return 0; }
        if e2 & (R | W | X) != 0 { return 0x4000_0000; }
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return 0; }
        if e1 & (R | W | X) != 0 { return 0x20_0000; }
        let l0 = entry_pptr(e1);
        let e0 = read_entry(l0, i0);
        if e0 & V == 0 { return 0; }
        PAGE
    }
}

/// Map a 4 KiB page using existing page tables only (seL4 explicit PageTable
/// model: never allocates intermediate tables). Root is a pptr.
pub fn map_page(root: u64, vaddr: u64, paddr: u64, flags: u64) -> bool {
    unsafe {
        let Some((l0, i0)) = walk_to_l0(root, vaddr) else { return false };
        let d = (pte_ppn(paddr) << 10) | leaf_flags(flags);
        write_entry(l0, i0, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Kernel-internal / boot mapping: allocate any missing intermediate tables
/// from the kernel page-table allocator (never used by Page_Map).
pub fn map_page_alloc(root: u64, vaddr: u64, paddr: u64, flags: u64) {
    unsafe {
        let i2 = ((vaddr >> 30) & 0x1ff) as usize;
        let i1 = ((vaddr >> 21) & 0x1ff) as usize;
        let i0 = ((vaddr >> 12) & 0x1ff) as usize;
        let e2 = read_entry(root, i2);
        if e2 & V != 0 && e2 & (R | W | X) != 0 { return; }
        let l1 = if e2 & V != 0 { entry_pptr(e2) } else {
            let Some(t) = alloc_table() else { return };
            write_entry(root, i2, (pte_ppn(va_to_pa(t)) << 10) | V);
            t
        };
        let e1 = read_entry(l1, i1);
        if e1 & V != 0 && e1 & (R | W | X) != 0 { return; }
        let l0 = if e1 & V != 0 { entry_pptr(e1) } else {
            let Some(t) = alloc_table() else { return };
            write_entry(l1, i1, (pte_ppn(va_to_pa(t)) << 10) | V);
            t
        };
        let d = (pte_ppn(paddr) << 10) | leaf_flags(flags);
        write_entry(l0, i0, d);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
    }
}

/// Unmap every user leaf whose physical backing overlaps `[frame, frame+size)`.
pub fn unmap_frame_sized(root: u64, frame: u64, size: u64) -> usize {
    let sz = if size < PAGE { PAGE } else { size };
    let lo = frame & !0xfff;
    let hi = lo + sz;
    let mut cleared = 0usize;
    unsafe {
        for i2 in 0..256usize {
            let e2 = read_entry(root, i2);
            if e2 & V == 0 { continue; }
            if e2 & (R | W | X) != 0 {
                let base = entry_pa(e2) & !0x3fff_ffff;
                if lo < base + 0x4000_0000 && hi > base { write_entry(root, i2, 0); cleared += 1; }
                continue;
            }
            let l1 = entry_pptr(e2);
            for i1 in 0..ENTRIES {
                let e1 = read_entry(l1, i1);
                if e1 & V == 0 { continue; }
                if e1 & (R | W | X) != 0 {
                    let base = entry_pa(e1) & !0x1f_ffff;
                    if lo < base + 0x20_0000 && hi > base { write_entry(l1, i1, 0); cleared += 1; }
                    continue;
                }
                let l0 = entry_pptr(e1);
                for i0 in 0..ENTRIES {
                    let e0 = read_entry(l0, i0);
                    if e0 & V == 0 { continue; }
                    let base = entry_pa(e0);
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
            let base = entry_pa(e2) & !0x3fff_ffff;
            let perm = e2 & PERM;
            let l1 = match alloc_table() { Some(t) => t, None => return false };
            for i in 0..ENTRIES {
                let pa = base + (i as u64) * 0x20_0000;
                write_entry(l1, i, (pte_ppn(pa) << 10) | V | perm);
            }
            write_entry(root, i2, (pte_ppn(va_to_pa(l1)) << 10) | V);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 || e1 & (R | W | X) == 0 { return false; }
        let base = entry_pa(e1) & !0x1f_ffff;
        let perm = e1 & PERM;
        let l0 = match alloc_table() { Some(t) => t, None => return false };
        for i in 0..ENTRIES {
            let pa = base + (i as u64) * PAGE;
            write_entry(l0, i, (pte_ppn(pa) << 10) | V | perm);
        }
        write_entry(l1, i1, (pte_ppn(va_to_pa(l0)) << 10) | V);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Physical address of a USER-accessible mapping for `vaddr`, or None if
/// unmapped, supervisor-only, or (when `write`) read-only.
pub fn probe_user_paddr(root: u64, vaddr: u64, write: bool) -> Option<u64> {
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return None; }
        let d = if e2 & (R | W | X) != 0 { e2 } else {
            let l1 = entry_pptr(e2);
            let e1 = read_entry(l1, i1);
            if e1 & V == 0 { return None; }
            if e1 & (R | W | X) != 0 { e1 } else {
                let l0 = entry_pptr(e1);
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

pub fn map_identity_range(root: u64, from: u64, to: u64) {
    let mut a = from & !0xfff;
    while a < to { map_page_alloc(root, a, a, PTE_PRESENT | PTE_WRITE); a += PAGE; }
}
/// Kernel MMIO (CLINT/PLIC/UART) is already covered by the direct-map 1 GiB
/// leaf at PPTR_BASE; nothing to add.
pub fn map_mmio(_root: u64, _paddr: u64) {}
pub fn map_mmio_user_rw(root: u64, vaddr: u64, paddr: u64, write: bool) -> bool { map_device_user_rw(root, vaddr, paddr, write) }

/// Clear every user Sv39 leaf PTE in `root` that maps `frame`.
pub fn unmap_frame(root: u64, frame: u64) -> usize {
    let want = pte_ppn(frame & !0xfff);
    let fbytes = frame & !0xfff;
    let mut cleared = 0usize;
    unsafe {
        for i2 in 0..256usize {
            let e2 = read_entry(root, i2);
            if e2 & V == 0 { continue; }
            if e2 & (R | W | X) != 0 {
                let base = entry_pa(e2) & !0x3fff_ffff;
                if fbytes >= base && fbytes < base + 0x4000_0000 {
                    write_entry(root, i2, 0);
                    cleared += 1;
                }
                continue;
            }
            let l1 = entry_pptr(e2);
            for i1 in 0..ENTRIES {
                let e1 = read_entry(l1, i1);
                if e1 & V == 0 { continue; }
                if e1 & (R | W | X) != 0 {
                    let base = entry_pa(e1) & !0x1f_ffff;
                    if fbytes >= base && fbytes < base + 0x20_0000 {
                        write_entry(l1, i1, 0);
                        cleared += 1;
                    }
                    continue;
                }
                let l0 = entry_pptr(e1);
                for i0 in 0..ENTRIES {
                    let e0 = read_entry(l0, i0);
                    if e0 & V == 0 { continue; }
                    if ((e0 >> 10) & PPN_MASK) == want {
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

/// The "CR3" handle: kernel pointer (pptr) of the current satp L2 root.
pub fn read_cr3() -> u64 {
    let s: u64;
    unsafe { core::arch::asm!("csrr {}, satp", out(reg) s, options(nomem, nostack)); }
    pa_to_va((s & PPN_MASK) << 12)
}
pub unsafe fn load_cr3(root: u64) {
    // satp = MODE(8=Sv39)<<60 | ASID<<44 | PPN. ASID 0; PPN = pa>>12.
    let satp = (8u64 << 60) | ((va_to_pa(root) >> 12) & PPN_MASK);
    core::arch::asm!("csrw satp, {}", "sfence.vma", in(reg) satp, options(nomem, nostack));
}
pub fn cr3_value(root: u64, _pcid: u16) -> u64 { va_to_pa(root) }

/// Install `child_pa` (a PageTable's page PA) into the parent table at `level`
/// (1=L1 in L2 root, 2=L0 in L1) for `vaddr`; parent tables must exist.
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
        let l1 = entry_pptr(e2);
        if level == 2 {
            if read_entry(l1, i1) & V != 0 { return false; }
            write_entry(l1, i1, (pte_ppn(child_pa) << 10) | V);
            return true;
        }
        false
    }
}

/// seL4 `RISCVPageTableMap`: install `child_pa` at whatever level
/// `lookupPTSlot` chooses for `vaddr`. Returns the installed level (1 or 2).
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
        if e2 & (R | W | X) != 0 { return None; }
        let l1 = entry_pptr(e2);
        if read_entry(l1, i1) & V != 0 { return None; }
        write_entry(l1, i1, (pte_ppn(child_pa) << 10) | V);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        Some(2)
    }
}

/// Remove PageTable page `child_pa` from wherever it is installed under the
/// Sv39 root for `vaddr` (L1 in root or L0 in an L1 table).
pub fn detach_table_auto(root: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
        let l1 = entry_pptr(e2);
        let e = read_entry(l1, i1);
        if e & V == 0 || e & (R | W | X) != 0 || entry_pa(e) != child_pa { return false; }
        write_entry(l1, i1, 0);
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Remove PageTable page `child_pa` from its parent at `level`/`vaddr`.
pub fn detach_table(root: u64, _level: u64 , vaddr: u64, child_pa: u64) -> bool {
    // seL4 unmapPageTable(asid, vptr, target_pt): walk down from the root and
    // clear the first table entry pointing at `child_pa`.
    if root == 0 || child_pa == 0 { return false; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return false; }
        if entry_pa(e2) == child_pa {
            write_entry(root, i2, 0);
        } else {
            let l1 = entry_pptr(e2);
            let e1 = read_entry(l1, i1);
            if e1 & V == 0 || e1 & (R | W | X) != 0 { return false; }
            if entry_pa(e1) != child_pa { return false; }
            write_entry(l1, i1, 0);
        }
        core::arch::asm!("sfence.vma", options(nomem, nostack));
        true
    }
}

/// Kernel pointer (pptr) of the page-table page at `level` (0=L2 root, 1=L1,
/// 2=L0) covering `vaddr`, or None when absent / a megapage leaf stops it.
pub fn pt_table_at(root: u64, level: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return None; }
    if level == 0 { return Some(root); }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 || e2 & (R | W | X) != 0 { return None; }
        let l1 = entry_pptr(e2);
        if level == 1 { return Some(l1); }
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 || e1 & (R | W | X) != 0 { return None; }
        Some(entry_pptr(e1))
    }
}

/// Free the Sv39 page-table tree of a dying VSpace (user half only; the kernel
/// half L2[256..512] is shared and never freed here). Leaf frames are owned by
/// Frame/SharedPage/SharedRegion/Untyped objects and are never freed here.
pub fn free_user_space(root: u64) {
    if root == 0 { return; }
    unsafe {
        for i2 in 0..256usize {
            let e2 = read_entry(root, i2);
            if e2 & V == 0 || e2 & (R | W | X) != 0 { continue; }
            let l1 = entry_pptr(e2);
            for i1 in 0..ENTRIES {
                let e1 = read_entry(l1, i1);
                if e1 & V == 0 || e1 & (R | W | X) != 0 { continue; }
                let l0 = entry_pptr(e1);
                let l0_pa = va_to_pa(l0);
                if !crate::pmm::in_boot_untyped(l0_pa) {
                    crate::pmm::free_meta_or_frame(l0_pa);
                }
            }
            let l1_pa = va_to_pa(l1);
            if !crate::pmm::in_boot_untyped(l1_pa) {
                crate::pmm::free_meta_or_frame(l1_pa);
            }
        }
        let rpa = va_to_pa(root);
        if !crate::pmm::in_boot_untyped(rpa) {
            crate::pmm::free_meta_or_frame(rpa);
        }
    }
}

pub fn unmap_va(root: u64, vaddr: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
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
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return false; }
        if e1 & (R | W | X) != 0 {
            write_entry(l1, i1, 0);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l0 = entry_pptr(e1);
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
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return false; }
        if e1 & (R | W | X) != 0 {
            let mut d = e1 & !(W | U | X | R);
            d |= leaf_flags(flags);
            write_entry(l1, i1, d);
            core::arch::asm!("sfence.vma", options(nomem, nostack));
            return true;
        }
        let l0 = entry_pptr(e1);
        let e = read_entry(l0, i0);
        if e & V == 0 { return false; }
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
pub fn map_user_ex(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool) -> Option<()> {
    let mut flags = PTE_PRESENT | PTE_USER;
    if write { flags |= PTE_WRITE; }
    if !exec { flags |= PTE_NX; }
    map_page_alloc(root, vaddr, paddr, flags);
    Some(())
}

/// Record the shared kernel root from the hardware `satp` (the M-mode shim
/// installed the seL4 high-half root before entering S-mode).
pub fn mmu_on() {
    let s: u64;
    unsafe { core::arch::asm!("csrr {}, satp", out(reg) s, options(nomem, nostack)); }
    let root = pa_to_va((s & PPN_MASK) << 12);
    KERNEL_ROOT.store(root, core::sync::atomic::Ordering::SeqCst);
}

pub fn map_device_user_rw(root: u64, vaddr: u64, paddr: u64, write: bool) -> bool {
    map_device_user_attrs(root, vaddr, paddr, write, false, 0)
}

pub fn map_device_user_attrs(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool, attrs: u64) -> bool {
    let exec = exec && attrs & crate::abi::vm_attr::EXECUTE_NEVER == 0;
    map_user_ex(root, vaddr, paddr, write, exec).is_some()
}

/// Translate a virtual address to a physical address by walking Sv39 `root`
/// (pptr). Returns the full physical address including the in-page offset.
pub fn translate(root: u64, vaddr: u64) -> Option<u64> {
    unsafe {
        let i2 = ((vaddr >> 30) & 0x1ff) as usize;
        let i1 = ((vaddr >> 21) & 0x1ff) as usize;
        let i0 = ((vaddr >> 12) & 0x1ff) as usize;
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return None; }
        if e2 & (R|W|X) != 0 {
            return Some(entry_pa(e2) | (vaddr & 0x3fff_ffff));
        }
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return None; }
        if e1 & (R|W|X) != 0 {
            return Some(entry_pa(e1) | (vaddr & 0x1f_ffff));
        }
        let l0 = entry_pptr(e1);
        let e0 = read_entry(l0, i0);
        if e0 & V == 0 { return None; }
        Some(entry_pa(e0) | (vaddr & 0xfff))
    }
}

/// Full physical address for `vaddr` in `root`.
pub fn probe_paddr(root: u64, vaddr: u64) -> Option<u64> {
    translate(root, vaddr)
}

pub fn resolve_leaf(root: u64, vaddr: u64) -> Option<(u64, u64, bool)> {
    if root == 0 { return None; }
    let i2 = ((vaddr >> 30) & 0x1ff) as usize;
    let i1 = ((vaddr >> 21) & 0x1ff) as usize;
    let i0 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e2 = read_entry(root, i2);
        if e2 & V == 0 { return None; }
        if e2 & (R|W|X) != 0 { return Some((entry_pa(e2) | (vaddr & 0x3fff_ffff), 0x4000_0000, e2 & W != 0)); }
        let l1 = entry_pptr(e2);
        let e1 = read_entry(l1, i1);
        if e1 & V == 0 { return None; }
        if e1 & (R|W|X) != 0 { return Some((entry_pa(e1) | (vaddr & 0x1f_ffff), 0x20_0000, e1 & W != 0)); }
        let l0 = entry_pptr(e1);
        let e0 = read_entry(l0, i0);
        if e0 & V == 0 { return None; }
        Some((entry_pa(e0) | (vaddr & 0xfff), 0x1000, e0 & W != 0))
    }
}
