//! aarch64 4-level page tables (4 KiB granule, 48-bit VA). Same API as x86 paging.rs
//! so the shared core (object/sched/syscall) is unchanged. The "space" handle is the
//! kernel pointer (pptr) of the L0 root table (seL4 vspace_root_t*); hardware
//! registers (TTBR0/entries) carry physical addresses converted at the boundary.
//!
//! Kernel address-space model (seL4 `include/arch/arm/arch/64/mode/hardware.h`):
//!   * TTBR1 = the shared kernel root (built by `_start`): `PPTR_BASE` direct
//!     map (L0[511] -> L1; L1[0] -> L2 with 2 MiB Device blocks for the low
//!     1 GiB MMIO, L1[1..510] 1 GiB Normal blocks for RAM), and
//!     `L1[511]` -> L2 with 2 MiB Normal blocks mapping `KERNEL_ELF_BASE` to
//!     the physical kernel image. `pa_to_va(pa) = PPTR_BASE + pa`,
//!     `va_to_pa` handles the direct map and the image window, `kimg_pa`
//!     translates image symbols (`KERNEL_ELF_BASE` -> `KERNEL_ELF_PADDR_BASE`).
//!   * TTBR0 = the per-task user VSpace root (user mappings only; the kernel
//!     is not mapped in TTBR0).
//!   * `KDEV_BASE` is reserved for kernel device mappings (seL4
//!     `map_kernel_devices`); platform MMIO is reached through the direct map
//!     with Device attributes.
#![allow(dead_code)]

pub const PAGE: u64 = 4096;

/// seL4 `include/arch/arm/arch/64/mode/hardware.h` (non-hypervisor).
pub const PPTR_BASE: u64 = 0xffff_ff80_0000_0000;
pub const PPTR_TOP: u64 = 0xffff_ffff_c000_0000;
pub const KERNEL_ELF_PADDR_BASE: u64 = 0x4000_0000;
pub const KERNEL_ELF_BASE: u64 = 0xffff_ffff_c000_0000;
pub const KDEV_BASE: u64 = 0xffff_ffff_ffe0_0000;

/// `ptrFromPAddr`: physical address -> kernel direct-map pointer
/// (`PPTR_BASE + pa`, seL4 `ptrFromPAddr`).
#[inline(always)]
pub const fn pa_to_va(pa: u64) -> u64 { PPTR_BASE.wrapping_add(pa) }
/// `addrFromPPtr`: kernel pointer -> physical address. Kernel-image pointers
/// (`KERNEL_ELF_BASE..KDEV_BASE`) use the image offset; everything else lives
/// in the direct map (`va - PPTR_BASE`). Low (identity) addresses map to
/// themselves.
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

// Arch-neutral PTE flag bits (kept identical numerically to x86 so core code works;
// translated to real aarch64 descriptors in map_page).
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
/// Internal flag: map the leaf as Device-nGnRnE (seL4 armPageCacheable == 0).
pub const PTE_DEVICE: u64 = 1 << 4;
pub const PTE_NX: u64 = 1 << 63;

// aarch64 descriptor bits
const D_VALID: u64 = 1;
const D_TABLE: u64 = 1 << 1;
const D_AF: u64 = 1 << 10;
const D_SH_INNER: u64 = 3 << 8;
const D_ATTR_NORMAL: u64 = 1 << 2; // MAIR index1 = normal
const D_ATTR_DEVICE: u64 = 0 << 2; // MAIR index0 = device
const D_AP_USER: u64 = 1 << 6;
const D_UXN: u64 = 1 << 54;
const D_PXN: u64 = 1 << 53;
const D_LEAF_PERM: u64 = (1 << 6) | (1 << 7) | (7 << 2) | (3 << 8) | D_UXN | D_PXN;
const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

#[inline]
fn leaf_attr(flags: u64) -> u64 {
    if flags & PTE_DEVICE != 0 { D_ATTR_DEVICE } else { D_ATTR_NORMAL | D_SH_INNER }
}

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
unsafe fn read_entry(table: u64, i: usize) -> u64 {
    core::ptr::read_volatile((table + (i as u64) * 8) as *const u64)
}
unsafe fn write_entry(table: u64, i: usize, v: u64) {
    core::ptr::write_volatile((table + (i as u64) * 8) as *mut u64, v)
}
/// Kernel pointer of the table referenced by entry `e` (physical address field).
#[inline(always)]
fn entry_pptr(e: u64) -> u64 { pa_to_va(e & ADDR_MASK) }

/// The shared kernel root (TTBR1) pptr, built by `_start` in `.boot`.
pub fn boot_root() -> u64 {
    let raw: u64;
    unsafe { core::arch::asm!("mrs {}, ttbr1_el1", out(reg) raw, options(nomem, nostack)) };
    pa_to_va(raw & ADDR_MASK)
}

/// A new user VSpace root (kernel pointer): allocate a zeroed L0 page.
/// Kernel mappings live in TTBR1, so the user root only holds user mappings.
pub fn new_kernel_space() -> u64 {
    alloc_table().unwrap_or_else(|| pa_to_va(0x4A00_0000))
}

/// Initialise a VSpace root page (from an untyped): the untyped memory is
/// already zeroed; the root holds user mappings only (kernel is TTBR1).
pub fn init_vspace_root(base: u64) -> bool {
    if base == 0 || base & 0xfff != 0 { return false; }
    zero_table(base);
    true
}

/// Walk existing tables L0->L1->L2->L3 for `vaddr`; returns (L3 pptr, L3 index).
unsafe fn walk_to_l3(root: u64, vaddr: u64) -> Option<(u64, usize)> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    let e0 = read_entry(root, i0);
    if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
    let l1 = entry_pptr(e0);
    let e1 = read_entry(l1, i1);
    if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return None; }
    let l2 = entry_pptr(e1);
    let e2 = read_entry(l2, i2);
    if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return None; }
    let l3 = entry_pptr(e2);
    Some((l3, i3))
}

pub fn missing_leaf_bits(root: u64, vaddr: u64, size: u64) -> Option<u64> {
    if root == 0 { return Some(39); }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return Some(39); }
        let l1 = entry_pptr(e0);
        if size == 0x4000_0000 { return None; }
        let e1 = read_entry(l1, i1);
        if size == 0x20_0000 {
            if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return Some(30); }
            return None;
        }
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return Some(30); }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return Some(21); }
        None
    }
}

pub fn table_parent_missing_bits(root: u64, level: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return Some(39); }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        if level <= 1 { return None; }
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return Some(39); }
        if level == 2 { return None; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return Some(30); }
        let l2 = entry_pptr(e1);
        if level == 3 {
            let e2 = read_entry(l2, i2);
            if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return Some(21); }
        }
        None
    }
}

pub fn map_page_size(root: u64, vaddr: u64, paddr: u64, flags: u64, size: u64) -> bool {
    if size == PAGE {
        return map_page(root, vaddr, paddr, flags);
    }
    if size != 0x20_0000 && size != 0x4000_0000 { return false; }
    if vaddr & (size - 1) != 0 || paddr & (size - 1) != 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = entry_pptr(e0);
        if size == 0x4000_0000 {
            let e1 = read_entry(l1, i1);
            if e1 & D_VALID != 0 { return false; }
            let mut d = (paddr & !0x3fff_ffff) | D_VALID | D_AF | leaf_attr(flags);
            if flags & PTE_USER != 0 { d |= D_AP_USER; }
            if flags & PTE_WRITE == 0 { d |= 1 << 7; }
            if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
            write_entry(l1, i1, d);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return false; }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID != 0 { return false; }
        let mut d = (paddr & !0x1f_ffff) | D_VALID | D_AF | leaf_attr(flags);
        if flags & PTE_USER != 0 { d |= D_AP_USER; }
        if flags & PTE_WRITE == 0 { d |= 1 << 7; }
        if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
        write_entry(l2, i2, d);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

pub fn probe_mapped_size(root: u64, vaddr: u64) -> u64 {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return 0; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return 0; }
        if (e1 & D_TABLE) != D_TABLE { return 0x4000_0000; }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return 0; }
        if (e2 & D_TABLE) != D_TABLE { return 0x20_0000; }
        let l3 = entry_pptr(e2);
        let e3 = read_entry(l3, i3);
        if e3 & D_VALID == 0 { return 0; }
        PAGE
    }
}

pub fn map_page(root: u64, vaddr: u64, paddr: u64, flags: u64) -> bool {
    unsafe {
        let Some((l3, i3)) = walk_to_l3(root, vaddr) else { return false };
        let mut d = (paddr & !0xfff) | D_VALID | D_AF | leaf_attr(flags) | D_TABLE;
        if flags & PTE_USER != 0 { d |= D_AP_USER; }
        if flags & PTE_WRITE == 0 { d |= 1 << 7; }
        if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
        write_entry(l3, i3, d);
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
        true
    }
}

pub fn map_page_alloc(root: u64, vaddr: u64, paddr: u64, flags: u64) {
    unsafe {
        let i0 = ((vaddr >> 39) & 0x1ff) as usize;
        let i1 = ((vaddr >> 30) & 0x1ff) as usize;
        let i2 = ((vaddr >> 21) & 0x1ff) as usize;
        let i3 = ((vaddr >> 12) & 0x1ff) as usize;
        let e0 = read_entry(root, i0);
        if e0 & D_VALID != 0 && (e0 & D_TABLE) == 0 { return; }
        let l1 = if e0 & D_VALID == 0 {
            let Some(t) = alloc_table() else { return };
            write_entry(root, i0, va_to_pa(t) | D_VALID | D_TABLE);
            t
        } else { entry_pptr(e0) };
        let mut e1 = read_entry(l1, i1);
        if e1 & D_VALID != 0 && (e1 & D_TABLE) == 0 { return; }
        let l2 = if e1 & D_VALID == 0 {
            let Some(t) = alloc_table() else { return };
            write_entry(l1, i1, va_to_pa(t) | D_VALID | D_TABLE);
            t
        } else { entry_pptr(e1) };
        e1 = read_entry(l2, i2);
        if e1 & D_VALID != 0 && (e1 & D_TABLE) == 0 { return; }
        let l3 = if e1 & D_VALID == 0 {
            let Some(t) = alloc_table() else { return };
            write_entry(l2, i2, va_to_pa(t) | D_VALID | D_TABLE);
            t
        } else { entry_pptr(e1) };
        let mut d = (paddr & !0xfff) | D_VALID | D_AF | leaf_attr(flags) | D_TABLE;
        if flags & PTE_USER != 0 { d |= D_AP_USER; }
        if flags & PTE_WRITE == 0 { d |= 1 << 7; }
        if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
        write_entry(l3, i3, d);
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
    }
}

pub fn map_identity_range(root: u64, from: u64, to: u64) {
    let mut a = from & !0xfff;
    while a < to { map_page_alloc(root, a, a, PTE_PRESENT | PTE_WRITE); a += PAGE; }
}
pub fn map_mmio(_root: u64, _paddr: u64) {}
pub fn map_mmio_user_rw(root: u64, vaddr: u64, paddr: u64, write: bool) -> bool {
    map_device_user_rw(root, vaddr, paddr, write)
}

pub fn unmap_frame(root: u64, frame: u64) -> usize {
    let want = frame & !0xfff;
    let mut cleared = 0usize;
    unsafe {
        for i0 in 0..512usize {
            let e0 = read_entry(root, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = entry_pptr(e0);
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 { continue; }
                if (e1 & D_TABLE) != D_TABLE {
                    let base = e1 & 0x0000_FFFF_C000_0000;
                    if want >= base && want < base + 0x4000_0000 {
                        write_entry(l1, i1, 0);
                        cleared += 1;
                    }
                    continue;
                }
                let l2 = entry_pptr(e1);
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 { continue; }
                    if (e2 & D_TABLE) != D_TABLE {
                        let base = e2 & 0x0000_FFFF_FFE0_0000;
                        if want >= base && want < base + 0x20_0000 {
                            write_entry(l2, i2, 0);
                            cleared += 1;
                        }
                        continue;
                    }
                    let l3 = entry_pptr(e2);
                    for i3 in 0..512usize {
                        let e3 = read_entry(l3, i3);
                        if e3 & D_VALID == 0 { continue; }
                        if (e3 & ADDR_MASK) == want {
                            write_entry(l3, i3, 0);
                            cleared += 1;
                        }
                    }
                }
            }
        }
        if cleared > 0 {
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        }
    }
    cleared
}

/// The "CR3" handle: kernel pointer (pptr) of the current TTBR0 root.
pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack)) };
    pa_to_va(v & ADDR_MASK)
}
pub unsafe fn load_cr3(root: u64) {
    core::arch::asm!("msr ttbr0_el1, {v}", "dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb",
        v = in(reg) va_to_pa(root), options(nomem, nostack));
}
pub fn cr3_value(root: u64, _pcid: u16) -> u64 { va_to_pa(root) }

pub fn detach_table(root: u64, _level: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        if (e0 & ADDR_MASK) == child_pa {
            write_entry(root, i0, 0);
        } else {
            let l1 = entry_pptr(e0);
            let e1 = read_entry(l1, i1);
            if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return false; }
            if (e1 & ADDR_MASK) == child_pa {
                write_entry(l1, i1, 0);
            } else {
                let l2 = entry_pptr(e1);
                let e2 = read_entry(l2, i2);
                if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return false; }
                if (e2 & ADDR_MASK) == child_pa {
                    write_entry(l2, i2, 0);
                } else {
                    return false;
                }
            }
        }
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

pub fn attach_table(root: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 || child_pa & 0xfff != 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        if level == 1 {
            if read_entry(root, i0) & D_VALID != 0 { return false; }
            write_entry(root, i0, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || e0 & D_TABLE == 0 { return false; }
        let l1 = entry_pptr(e0);
        if level == 2 {
            if read_entry(l1, i1) & D_VALID != 0 { return false; }
            write_entry(l1, i1, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || e1 & D_TABLE == 0 { return false; }
        let l2 = entry_pptr(e1);
        if level == 3 {
            if read_entry(l2, i2) & D_VALID != 0 { return false; }
            write_entry(l2, i2, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        false
    }
}

pub fn attach_table_auto(root: u64, vaddr: u64, child_pa: u64) -> Option<u64> {
    if root == 0 || child_pa == 0 || child_pa & 0xfff != 0 { return None; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 {
            write_entry(root, i0, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return Some(1);
        }
        if (e0 & D_TABLE) == 0 { return None; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 {
            write_entry(l1, i1, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return Some(2);
        }
        if (e1 & D_TABLE) == 0 { return None; }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID != 0 { return None; }
        write_entry(l2, i2, child_pa | D_VALID | D_TABLE);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        Some(3)
    }
}

pub fn detach_table_auto(root: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        if (e0 & ADDR_MASK) == child_pa { write_entry(root, i0, 0); }
        else {
            let l1 = entry_pptr(e0);
            let e1 = read_entry(l1, i1);
            if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return false; }
            if (e1 & ADDR_MASK) == child_pa { write_entry(l1, i1, 0); }
            else {
                let l2 = entry_pptr(e1);
                let e2 = read_entry(l2, i2);
                if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return false; }
                if (e2 & ADDR_MASK) == child_pa { write_entry(l2, i2, 0); }
                else { return false; }
            }
        }
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

/// Kernel pointer of the page-table page at `level` covering `vaddr`, or None.
pub fn pt_table_at(root: u64, level: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return None; }
    if level == 0 { return Some(root); }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let l1 = entry_pptr(e0);
        if level == 1 { return Some(l1); }
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return None; }
        let l2 = entry_pptr(e1);
        if level == 2 { return Some(l2); }
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return None; }
        Some(entry_pptr(e2))
    }
}

/// Free the L0..L3 page-table tree of a dying VSpace (kernel-allocated tables
/// only; untyped-backed PageTable pages are skipped by free_meta_or_frame).
pub fn free_user_space(root: u64) {
    if root == 0 { return; }
    unsafe {
        for i0 in 0..512usize {
            let e0 = read_entry(root, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = entry_pptr(e0);
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 || (e1 & D_TABLE) != D_TABLE { continue; }
                let l2 = entry_pptr(e1);
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 || (e2 & D_TABLE) != D_TABLE { continue; }
                    let l3 = entry_pptr(e2);
                    let pa = va_to_pa(l3);
                    if !crate::pmm::in_boot_untyped(pa) { crate::pmm::free_meta_or_frame(pa); }
                }
                let pa = va_to_pa(l2);
                if !crate::pmm::in_boot_untyped(pa) { crate::pmm::free_meta_or_frame(pa); }
            }
            let pa = va_to_pa(l1);
            if !crate::pmm::in_boot_untyped(pa) { crate::pmm::free_meta_or_frame(pa); }
        }
        let rpa = va_to_pa(root);
        if !crate::pmm::in_boot_untyped(rpa) { crate::pmm::free_meta_or_frame(rpa); }
    }
}

/// Full physical address for `vaddr` in root `root` (4 levels, 48-bit VA).
pub fn probe_paddr(root: u64, vaddr: u64) -> Option<u64> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 { return None; }
        if (e0 & D_TABLE) != D_TABLE { return None; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return None; }
        if (e1 & D_TABLE) != D_TABLE {
            return Some((e1 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3fff_ffff));
        }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return None; }
        if (e2 & D_TABLE) != D_TABLE {
            return Some((e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff));
        }
        let l3 = entry_pptr(e2);
        let e3 = read_entry(l3, i3);
        if e3 & D_VALID == 0 { return None; }
        Some((e3 & ADDR_MASK) | (vaddr & 0xfff))
    }
}

pub fn unmap_va(root: u64, vaddr: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
        let i0 = ((va >> 39) & 0x1ff) as usize;
        let i1 = ((va >> 30) & 0x1ff) as usize;
        let i2 = ((va >> 21) & 0x1ff) as usize;
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        if (e1 & D_TABLE) != D_TABLE {
            write_entry(l1, i1, 0);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return false; }
        if (e2 & D_TABLE) != D_TABLE {
            write_entry(l2, i2, 0);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l3 = entry_pptr(e2);
        let i3 = ((va >> 12) & 0x1ff) as usize;
        let e = read_entry(l3, i3);
        if e & D_VALID == 0 { return false; }
        write_entry(l3, i3, 0);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

pub fn protect_va(root: u64, vaddr: u64, flags: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
        let i0 = ((va >> 39) & 0x1ff) as usize;
        let i1 = ((va >> 30) & 0x1ff) as usize;
        let i2 = ((va >> 21) & 0x1ff) as usize;
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        if (e1 & D_TABLE) != D_TABLE {
            let mut d = e1 & !D_LEAF_PERM;
            d |= leaf_attr(flags);
            if flags & PTE_USER != 0 { d |= D_AP_USER; }
            if flags & PTE_WRITE == 0 { d |= 1 << 7; }
            if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
            write_entry(l1, i1, d);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return false; }
        if (e2 & D_TABLE) != D_TABLE {
            let mut d = e2 & !D_LEAF_PERM;
            d |= leaf_attr(flags);
            if flags & PTE_USER != 0 { d |= D_AP_USER; }
            if flags & PTE_WRITE == 0 { d |= 1 << 7; }
            if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
            write_entry(l2, i2, d);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l3 = entry_pptr(e2);
        let i3 = ((va >> 12) & 0x1ff) as usize;
        let e = read_entry(l3, i3);
        if e & D_VALID == 0 { return false; }
        let mut d = e & !D_LEAF_PERM;
        d |= leaf_attr(flags);
        if flags & PTE_USER != 0 { d |= D_AP_USER; }
        if flags & PTE_WRITE == 0 { d |= 1 << 7; }
        if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
        write_entry(l3, i3, d);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

pub fn unmap_frame_sized(root: u64, frame: u64, size: u64) -> usize {
    let sz = if size < PAGE { PAGE } else { size };
    let lo = frame & !0xfff;
    let hi = lo + sz;
    let mut cleared = 0usize;
    unsafe {
        for i0 in 0..512usize {
            let e0 = read_entry(root, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = entry_pptr(e0);
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 { continue; }
                if (e1 & D_TABLE) != D_TABLE {
                    let base = e1 & 0x0000_FFFF_C000_0000;
                    if lo < base + 0x4000_0000 && hi > base { write_entry(l1, i1, 0); cleared += 1; }
                    continue;
                }
                let l2 = entry_pptr(e1);
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 { continue; }
                    if (e2 & D_TABLE) != D_TABLE {
                        let base = e2 & 0x0000_FFFF_FFE0_0000;
                        if lo < base + 0x20_0000 && hi > base { write_entry(l2, i2, 0); cleared += 1; }
                        continue;
                    }
                    let l3 = entry_pptr(e2);
                    for i3 in 0..512usize {
                        let e3 = read_entry(l3, i3);
                        if e3 & D_VALID == 0 { continue; }
                        let base = e3 & ADDR_MASK;
                        if base >= lo && base < hi { write_entry(l3, i3, 0); cleared += 1; }
                    }
                }
            }
        }
        if cleared > 0 {
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        }
    }
    cleared
}

pub fn split_huge(root: u64, vaddr: u64) -> bool {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = entry_pptr(e0);
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        if (e1 & D_TABLE) != D_TABLE {
            let base = e1 & 0x0000_FFFF_C000_0000;
            let perm = e1 & !ADDR_MASK;
            let Some(l2) = alloc_table() else { return false };
            for i in 0..512usize {
                let pa = base + (i as u64) * 0x20_0000;
                write_entry(l2, i, pa | perm | D_VALID);
            }
            write_entry(l1, i1, va_to_pa(l2) | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l2 = entry_pptr(e1);
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == D_TABLE { return false; }
        let base = e2 & 0x0000_FFFF_FFE0_0000;
        let perm = e2 & !ADDR_MASK;
        let Some(l3) = alloc_table() else { return false };
        for i in 0..512usize {
            let pa = base + (i as u64) * PAGE;
            write_entry(l3, i, pa | perm | D_VALID | D_TABLE);
        }
        write_entry(l2, i2, va_to_pa(l3) | D_VALID | D_TABLE);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

pub fn probe_user_paddr(root: u64, vaddr: u64, write: bool) -> Option<u64> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let e1 = read_entry(entry_pptr(e0), i1);
        if e1 & D_VALID == 0 { return None; }
        let d = if (e1 & D_TABLE) != D_TABLE {
            e1
        } else {
            let e2 = read_entry(entry_pptr(e1), i2);
            if e2 & D_VALID == 0 { return None; }
            if (e2 & D_TABLE) != D_TABLE {
                e2
            } else {
                let e3 = read_entry(entry_pptr(e2), i3);
                if e3 & D_VALID == 0 { return None; }
                e3
            }
        };
        if d & D_AP_USER == 0 { return None; }
        if write && d & (1 << 7) != 0 { return None; }
        probe_paddr(root, vaddr)
    }
}

pub fn map_user_low(root: u64, vaddr: u64, paddr: u64) -> Option<()> {
    map_page_alloc(root, vaddr, paddr, PTE_PRESENT | PTE_USER);
    Some(())
}

pub fn map_user_ex(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool) -> Option<()> {
    let mut flags = PTE_PRESENT | PTE_USER;
    if write { flags |= PTE_WRITE; }
    if !exec { flags |= PTE_NX; }
    map_page_alloc(root, vaddr, paddr, flags);
    Some(())
}

pub fn map_device_user_rw(root: u64, vaddr: u64, paddr: u64, write: bool) -> bool {
    map_device_user_attrs(root, vaddr, paddr, write, false, 0)
}

pub fn map_device_user_attrs(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool, attrs: u64) -> bool {
    let cacheable = attrs & crate::abi::vm_attr::CACHEABLE != 0;
    let mut flags = PTE_PRESENT | PTE_USER;
    if !exec || attrs & crate::abi::vm_attr::EXECUTE_NEVER != 0 { flags |= PTE_NX; }
    if write { flags |= PTE_WRITE; }
    if !cacheable { flags |= PTE_DEVICE; }
    let ok = map_page(root, vaddr, paddr, flags);
    if ok {
        unsafe { core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack)); }
    }
    ok
}

pub fn resolve_leaf(root: u64, vaddr: u64) -> Option<(u64, u64, bool)> {
    if root == 0 { return None; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let e1 = read_entry(entry_pptr(e0), i1);
        if e1 & D_VALID == 0 { return None; }
        if (e1 & D_TABLE) != D_TABLE {
            let pa = (e1 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3fff_ffff);
            return Some((pa, 0x4000_0000, e1 & (1 << 7) == 0));
        }
        let e2 = read_entry(entry_pptr(e1), i2);
        if e2 & D_VALID == 0 { return None; }
        if (e2 & D_TABLE) != D_TABLE {
            let pa = (e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff);
            return Some((pa, 0x20_0000, e2 & (1 << 7) == 0));
        }
        let e3 = read_entry(entry_pptr(e2), i3);
        if e3 & D_VALID == 0 { return None; }
        let pa = (e3 & ADDR_MASK) | (vaddr & 0xfff);
        Some((pa, 0x1000, e3 & (1 << 7) == 0))
    }
}

pub fn resolve_pa(root: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return None; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let e1 = read_entry(entry_pptr(e0), i1);
        if e1 & D_VALID == 0 { return None; }
        if (e1 & D_TABLE) != D_TABLE { return Some((e1 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3fff_ffff)); }
        let e2 = read_entry(entry_pptr(e1), i2);
        if e2 & D_VALID == 0 { return None; }
        if (e2 & D_TABLE) != D_TABLE { return Some((e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff)); }
        let e3 = read_entry(entry_pptr(e2), i3);
        if e3 & D_VALID == 0 { return None; }
        Some((e3 & ADDR_MASK) | (vaddr & 0xfff))
    }
}
