//! aarch64 4-level page tables (4 KiB granule, 48-bit VA). Same API as x86 paging.rs
//! so the shared core (object/sched/syscall) is unchanged. The "space" handle is the
//! physical address of the L0 table (analogous to x86 CR3).
//!
//! Kernel address-space model (ABI decision, see docs/KERNEL-ABI.md
//! "Kernel address-space layout"): aarch64 is **identity-linked**
//! (`pptr == paddr`): the kernel image is linked at physical `0x4000_0000`,
//! the direct map is the low identity map (`L0[0]`, 1 GiB blocks), and device
//! MMIO (GIC/UART) is reached through the same identity map. `PPTR_BASE` /
//! `PPTR_TOP` / `KERNEL_ELF_BASE` below record the seL4 non-hypervisor x86
//! constants for reference; making aarch64 use seL4's high-half PPTR window
//! is tracked as the remaining issue-#46 follow-up (docs/sel4-align.md).
//! This module is the single owner of the physical<->kernel-pointer rule.
#![allow(dead_code)]

pub const PAGE: u64 = 4096;

/// seL4 `include/arch/arm/arch/64/mode/hardware.h` constants (reference).
pub const PPTR_BASE: u64 = 0xffff_ff80_0000_0000;
pub const PPTR_TOP: u64 = 0xffff_ffff_c000_0000;
pub const KERNEL_ELF_PADDR_BASE: u64 = 0x4000_0000;
pub const KERNEL_ELF_BASE: u64 = 0xffff_ffff_c000_0000;
pub const KDEV_BASE: u64 = 0xffff_ffff_ffe0_0000;

/// `ptrFromPAddr`: physical address -> kernel pointer. aarch64 currently uses
/// the identity direct map (`pptr == paddr`).
#[inline(always)]
pub const fn pa_to_va(pa: u64) -> u64 { pa }
/// `addrFromPPtr`: kernel pointer -> physical address (identity).
#[inline(always)]
pub const fn va_to_pa(va: u64) -> u64 { va }
/// `addrFromKPPtr` for a kernel-image symbol: the image is linked at its
/// physical load address `0x4000_0000` (identity layout).
#[inline(always)]
pub const fn kimg_pa(va: u64) -> u64 { va }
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
const D_BLOCK: u64 = 0; // bit1=0 at L1/L2 with valid=1 => block/page
const D_AF: u64 = 1 << 10;    // Access Flag (required)
const D_SH_INNER: u64 = 3 << 8;
const D_ATTR_NORMAL: u64 = 1 << 2; // MAIR index1 = normal
const D_ATTR_DEVICE: u64 = 0 << 2; // MAIR index0 = device
// AP[2:1]: 00=EL1 RW/EL0 none; 01=EL1 RW/EL0 RW
const D_AP_USER: u64 = 1 << 6;
// Execute-never bits at every level: UXN = EL0 never executes, PXN = EL1 never
// executes. Data/stack/shared/MMIO leaves carry UXN|PXN unless map::EXEC was
// requested (PTE_NX is set by impl_arch for that case).
const D_UXN: u64 = 1 << 54;
const D_PXN: u64 = 1 << 53;
/// Leaf permission bits replaced by protect/split operations (AP[2:1],
/// AttrIndx, SH, UXN/PXN); AF is kept.
const D_LEAF_PERM: u64 = (1 << 6) | (1 << 7) | (7 << 2) | (3 << 8) | D_UXN | D_PXN;

#[inline]
fn leaf_attr(flags: u64) -> u64 {
    if flags & PTE_DEVICE != 0 { D_ATTR_DEVICE } else { D_ATTR_NORMAL | D_SH_INNER }
}

/// Frame allocator: bump a region of RAM (0x4800_0000.. beyond the kernel image).
fn alloc_frame() -> Option<u64> {
    // Prefer the kernel metadata pool so page-table tables are independent of
    // PMM fragmentation (fallback to the PMM when the pool is empty).
    crate::pmm::alloc_meta_frame().or_else(crate::pmm::alloc_frame)
}

fn zero_table(pa: u64) { unsafe { core::ptr::write_bytes(pa as *mut u8, 0, 0x1000) } }

unsafe fn read_entry(table: u64, i: usize) -> u64 { core::ptr::read_volatile((table + (i as u64)*8) as *const u64) }
unsafe fn write_entry(table: u64, i: usize, v: u64) { core::ptr::write_volatile((table + (i as u64)*8) as *mut u64, v) }

/// Global kernel L0 root: identity map of low 1 GiB device + RAM bank with 1
/// GiB L1 blocks, shared by every VSpace (seL4 `copyGlobalMappings`). Backed by
/// static BSS pages (inside the kernel image, reserved by the PMM) because it
/// is built in `mmu_on` before the PMM exists.
#[repr(C, align(4096))]
struct AlignTable([u64; 512]);
static mut GLOBAL_L0_STORAGE: AlignTable = AlignTable([0; 512]);
static mut GLOBAL_L1_STORAGE: AlignTable = AlignTable([0; 512]);
static GLOBAL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn global_root() -> u64 {
    let g = GLOBAL_ROOT.load(core::sync::atomic::Ordering::Acquire);
    if g != 0 { return g; }
    let l0 = (&raw const GLOBAL_L0_STORAGE) as u64;
    let l1 = (&raw const GLOBAL_L1_STORAGE) as u64;
    zero_table(l0);
    zero_table(l1);
    unsafe {
        write_entry(l0, 0, l1 | D_VALID | D_TABLE);
        let mut i = 0usize; let mut pa = 0u64;
        while i < 512 {
            let d = if i == 1 { D_ATTR_NORMAL | D_SH_INNER } else { D_ATTR_DEVICE };
            write_entry(l1, i, pa | D_VALID | D_AF | D_UXN | d);
            pa += 0x4000_0000; i += 1;
        }
    }
    let _ = GLOBAL_ROOT.compare_exchange(0, l0, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire);
    GLOBAL_ROOT.load(core::sync::atomic::Ordering::Acquire)
}

/// The boot/kernel L0 root (shared global mapping). Built before the PMM is
/// initialised, so it uses fixed bootstrap pages.
pub fn boot_root() -> u64 { global_root() }

/// A new kernel-managed VSpace root (boot/root-task VSpace): allocate an L0
/// page and copy the shared global kernel L0[0] entry into it.
pub fn new_kernel_space() -> u64 {
    let l0 = alloc_frame().unwrap_or(0x4A00_0000);
    let g = global_root();
    zero_table(l0);
    unsafe { write_entry(l0, 0, read_entry(g, 0)); }
    l0
}

/// Initialise a VSpace root page (from an untyped): zero it and copy the shared
/// global kernel L0[0] entry (seL4 `copyGlobalMappings`).
pub fn init_vspace_root(base: u64) -> bool {
    if base == 0 || base & 0xfff != 0 { return false; }
    let g = global_root();
    if g == 0 { return false; }
    // Untyped memory was already zeroed by Untyped_Retype; only install the
    // shared kernel mapping entry (seL4 copyGlobalMappings).
    unsafe { write_entry(base, 0, read_entry(g, 0)); }
    true
}

/// Walk existing tables L0->L1->L2->L3 for `vaddr`; returns (L3 phys, L3 index)
/// or None if any table is missing or a block leaf blocks the walk.
unsafe fn walk_to_l3(root: u64, vaddr: u64) -> Option<(u64, usize)> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    let e0 = read_entry(root, i0);
    if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
    let l1 = e0 & 0x0000_FFFF_FFFF_F000;
    let e1 = read_entry(l1, i1);
    if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return None; }
    let l2 = e1 & 0x0000_FFFF_FFFF_F000;
    let e2 = read_entry(l2, i2);
    if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return None; }
    let l3 = e2 & 0x0000_FFFF_FFFF_F000;
    Some((l3, i3))
}

/// Missing-page-table bits for a Frame_Map at `vaddr`/`size` (seL4 lookupPTSlot
/// semantics): Some(ptBitsLeft) when the leaf table path is missing, None when
/// the leaf table exists.
pub fn missing_leaf_bits(root: u64, vaddr: u64, size: u64) -> Option<u64> {
    if root == 0 { return Some(39); }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return Some(39); }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        if size == 0x4000_0000 { return None; }
        let e1 = read_entry(l1, i1);
        if size == 0x20_0000 {
            if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return Some(30); }
            return None;
        }
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return Some(30); }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return Some(21); }
        None
    }
}

/// Missing parent bits for PageTableMap at `level` (1=L1, 2=L2, 3=L3).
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
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return Some(30); }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        if level == 3 {
            let e2 = read_entry(l2, i2);
            if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return Some(21); }
        }
        None
    }
}

/// Map a huge Frame of `size` bytes (4096, 2 MiB, 1 GiB) at `vaddr` -> `paddr`
/// with a single block descriptor (L2 block for 2 MiB, L1 block for 1 GiB) when
/// the target slot is empty. Returns true on success. (seL4 Page_Map for a
/// large frame object.)
pub fn map_page_size(pml4: u64, vaddr: u64, paddr: u64, flags: u64, size: u64) -> bool {
    if size == PAGE {
        return map_page(pml4, vaddr, paddr, flags);
    }
    if size != 0x20_0000 && size != 0x4000_0000 { return false; }
    if vaddr & (size - 1) != 0 || paddr & (size - 1) != 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(pml4, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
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
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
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

/// Size in bytes of the leaf mapping covering `vaddr` (4096 / 2 MiB / 1 GiB), 0 if none.
pub fn probe_mapped_size(pml4: u64, vaddr: u64) -> u64 {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(pml4, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return 0; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return 0; }
        if (e1 & D_TABLE) != D_TABLE { return 0x4000_0000; }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return 0; }
        if (e2 & D_TABLE) != D_TABLE { return 0x20_0000; }
        let l3 = e2 & 0x0000_FFFF_FFFF_F000;
        let e3 = read_entry(l3, i3);
        if e3 & D_VALID == 0 { return 0; }
        PAGE
    }
}

/// Map a 4 KiB page using existing page tables only (seL4 explicit PageTable
/// model: never allocates intermediate tables). Returns false if a table is
/// missing or a block leaf blocks the walk.
pub fn map_page(pml4: u64, vaddr: u64, paddr: u64, flags: u64) -> bool {
    unsafe {
        let Some((l3, i3)) = walk_to_l3(pml4, vaddr) else { return false };
        let mut d = (paddr & !0xfff) | D_VALID | D_AF | leaf_attr(flags) | D_TABLE;
        if flags & PTE_USER != 0 { d |= D_AP_USER; }
        if flags & PTE_WRITE == 0 { d |= 1 << 7; }
        if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
        write_entry(l3, i3, d);
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
        true
    }
}

/// Kernel-internal / boot mapping: allocate any missing intermediate tables
/// from the kernel page-table allocator (never used by Page_Map).
pub fn map_page_alloc(pml4: u64, vaddr: u64, paddr: u64, flags: u64) {
    unsafe {
        let i0 = ((vaddr >> 39) & 0x1ff) as usize;
        let i1 = ((vaddr >> 30) & 0x1ff) as usize;
        let i2 = ((vaddr >> 21) & 0x1ff) as usize;
        let i3 = ((vaddr >> 12) & 0x1ff) as usize;
        let e0 = read_entry(pml4, i0);
        if e0 & D_VALID != 0 && (e0 & D_TABLE) == 0 { return; }
        let l1 = if e0 & D_VALID == 0 {
            let Some(t) = alloc_frame() else { return };
            zero_table(t);
            write_entry(pml4, i0, t | D_VALID | D_TABLE);
            t
        } else { e0 & 0x0000_FFFF_FFFF_F000 };
        let mut e1 = read_entry(l1, i1);
        if e1 & D_VALID != 0 && (e1 & D_TABLE) == 0 { return; }
        let l2 = if e1 & D_VALID == 0 {
            let Some(t) = alloc_frame() else { return };
            zero_table(t);
            write_entry(l1, i1, t | D_VALID | D_TABLE);
            t
        } else { e1 & 0x0000_FFFF_FFFF_F000 };
        e1 = read_entry(l2, i2);
        if e1 & D_VALID != 0 && (e1 & D_TABLE) == 0 { return; }
        let l3 = if e1 & D_VALID == 0 {
            let Some(t) = alloc_frame() else { return };
            zero_table(t);
            write_entry(l2, i2, t | D_VALID | D_TABLE);
            t
        } else { e1 & 0x0000_FFFF_FFFF_F000 };
        let mut d = (paddr & !0xfff) | D_VALID | D_AF | leaf_attr(flags) | D_TABLE;
        if flags & PTE_USER != 0 { d |= D_AP_USER; }
        if flags & PTE_WRITE == 0 { d |= 1 << 7; }
        if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
        write_entry(l3, i3, d);
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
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

pub fn unmap_frame(pml4: u64, frame: u64) -> usize {
    // Walk every leaf under this root (4 KiB pages, 2 MiB L2 blocks and 1 GiB
    // L1 blocks) and clear the entries that map physical `frame` (either an
    // exact 4 KiB page or a huge leaf covering `frame`).
    let want = frame & !0xfff;
    let mut cleared = 0usize;
    unsafe {
        for i0 in 0..256usize {
            // L0[0] is the kernel identity map; never touch it (user VAs live in
            // L0[1..], e.g. 0x80_0000_0000 => i0 = 1).
            if i0 == 0 { continue; }
            let e0 = read_entry(pml4, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = e0 & 0x0000_FFFF_FFFF_F000;
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 { continue; }
                if (e1 & D_TABLE) != D_TABLE {
                    // 1 GiB block leaf.
                    let base = e1 & 0x0000_FFFF_C000_0000;
                    if want >= base && want < base + 0x4000_0000 {
                        write_entry(l1, i1, 0);
                        cleared += 1;
                    }
                    continue;
                }
                let l2 = e1 & 0x0000_FFFF_FFFF_F000;
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 { continue; }
                    if (e2 & D_TABLE) != D_TABLE {
                        // 2 MiB block leaf.
                        let base = e2 & 0x0000_FFFF_FFE0_0000;
                        if want >= base && want < base + 0x20_0000 {
                            write_entry(l2, i2, 0);
                            cleared += 1;
                        }
                        continue;
                    }
                    let l3 = e2 & 0x0000_FFFF_FFFF_F000;
                    for i3 in 0..512usize {
                        let e3 = read_entry(l3, i3);
                        if e3 & D_VALID == 0 { continue; }
                        if (e3 & 0x0000_FFFF_FFFF_F000) == want {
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

/// The "CR3" handle: physical address of the L0 table. Read TTBR0.
pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack)) };
    v & 0x0000_FFFF_FFFF_F000
}
pub unsafe fn load_cr3(pml4: u64) {
    core::arch::asm!("msr ttbr0_el1, {v}", "dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb",
        v = in(reg) pml4, options(nomem, nostack));
}
pub fn cr3_value(pml4: u64, _pcid: u16) -> u64 { pml4 }
/// Remove PageTable page `child_pa` from its parent at `level`/`vaddr`.
pub fn detach_table(root: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        if level == 1 {
            let e = read_entry(root, i0);
            if e & D_VALID == 0 || (e & D_TABLE) == 0 || (e & 0x0000_FFFF_FFFF_F000) != child_pa { return false; }
            write_entry(root, i0, 0);
        } else {
            let e0 = read_entry(root, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
            let l1 = e0 & 0x0000_FFFF_FFFF_F000;
            if level == 2 {
                let e = read_entry(l1, i1);
                if e & D_VALID == 0 || (e & D_TABLE) == 0 || (e & 0x0000_FFFF_FFFF_F000) != child_pa { return false; }
                write_entry(l1, i1, 0);
            } else {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return false; }
                let l2 = e1 & 0x0000_FFFF_FFFF_F000;
                if level == 3 {
                    let e = read_entry(l2, i2);
                    if e & D_VALID == 0 || (e & D_TABLE) == 0 || (e & 0x0000_FFFF_FFFF_F000) != child_pa { return false; }
                    write_entry(l2, i2, 0);
                } else { return false; }
            }
        }
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

/// Install `child_pa` into the parent table at `level` (1=L1 in L0, 2=L2 in
/// L1, 3=L3 in L2) for `vaddr`; parent tables must exist and the slot be empty.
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
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        if level == 2 {
            if read_entry(l1, i1) & D_VALID != 0 { return false; }
            write_entry(l1, i1, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || e1 & D_TABLE == 0 { return false; }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        if level == 3 {
            if read_entry(l2, i2) & D_VALID != 0 { return false; }
            write_entry(l2, i2, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        false
    }
}

/// seL4 `ARMPageTableMap`: install `child_pa` at the first free level along
/// `lookupPTSlot` (L1 in L0, L2 in L1, L3 in L2). Returns the installed level
/// (1/2/3), or None if the walk reaches an occupied slot or a block leaf.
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
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 {
            write_entry(l1, i1, child_pa | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return Some(2);
        }
        if (e1 & D_TABLE) == 0 { return None; }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID != 0 { return None; }
        write_entry(l2, i2, child_pa | D_VALID | D_TABLE);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        Some(3)
    }
}

/// Remove PageTable page `child_pa` from wherever it is installed under the L0
/// root for `vaddr` (L1 in root, L2 in L1, L3 in L2).
pub fn detach_table_auto(root: u64, vaddr: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 { return false; }
        if (e0 & D_TABLE) == 0 { return false; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        if (e1 & D_TABLE) == 0 { return false; }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return false; }
        let l3 = e2 & 0x0000_FFFF_FFFF_F000;
        if l3 == child_pa {
            write_entry(l2, i2, 0);
        } else {
            let e0p = read_entry(root, i0) & 0x0000_FFFF_FFFF_F000;
            if e0p == child_pa { write_entry(root, i0, 0); }
            else if l1 == child_pa { write_entry(l1, i1, 0); }
            else { return false; }
        }
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

/// Physical address of the page-table page at `level` (0=L0 root, 1=L1,
/// 2=L2, 3=L3) covering `vaddr`, or None when absent / a block leaf stops it.
pub fn pt_table_at(root: u64, level: u64, vaddr: u64) -> Option<u64> {
    if root == 0 { return None; }
    if level == 0 { return Some(root); }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        if level == 1 { return Some(l1); }
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || (e1 & D_TABLE) == 0 { return None; }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        if level == 2 { return Some(l2); }
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == 0 { return None; }
        Some(e2 & 0x0000_FFFF_FFFF_F000)
    }
}

/// Free the L0..L3 page-table tree of a dying VSpace. PML4/L0[0] is the shared
/// global kernel mapping and is never freed here. Leaf frames are NOT freed:
/// they are owned by Frame/SharedPage/SharedRegion/Untyped objects (seL4:
/// VSpace does not own mapped frames). Only table frames allocated by the
/// kernel (not untyped-backed PageTable objects) are released.
pub fn free_user_space(pml4: u64) {
    if pml4 == 0 { return; }
    // Fast path for an empty VSpace: skip the ownership snapshots when no
    // user mappings exist (only the shared kernel entry at L0[0]).
    unsafe {
        let mut empty = true;
        for i0 in 1..256usize {
            let e0 = read_entry(pml4, i0);
            if e0 & D_VALID != 0 { empty = false; break; }
        }
        if empty {
            if !crate::pmm::in_boot_untyped(pml4) && !crate::pmm::in_kernel_meta(pml4) {
                crate::object::forget_pagetable_page(pml4);
                crate::pmm::free_meta_or_frame(pml4);
            }
            return;
        }
    }
    // seL4 deleteASID: only kernel/VSpace-owned page tables are freed here;
    // mapped leaf frames belong to their Frame capabilities.
    let untyped_pt = crate::object::UntypedPageIndex::build();
    unsafe {
        for i0 in 0..256usize {
            let e0 = read_entry(pml4, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = e0 & 0x0000_FFFF_FFFF_F000;
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 { continue; }
                if (e1 & D_TABLE) != D_TABLE { continue; }
                let l2 = e1 & 0x0000_FFFF_FFFF_F000;
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 { continue; }
                    if (e2 & D_TABLE) != D_TABLE { continue; }
                    let l3 = e2 & 0x0000_FFFF_FFFF_F000;
                    if i0 != 0 && !untyped_pt.contains(l3) && !crate::pmm::in_boot_untyped(l3) {
                        crate::object::forget_pagetable_page(l3);
                        crate::pmm::free_meta_or_frame(l3);
                    }
                }
                if i0 != 0 && !untyped_pt.contains(l2) && !crate::pmm::in_boot_untyped(l2) {
                    crate::object::forget_pagetable_page(l2);
                    crate::pmm::free_meta_or_frame(l2);
                }
            }
            if i0 != 0 && !untyped_pt.contains(l1) && !crate::pmm::in_boot_untyped(l1) {
                crate::object::forget_pagetable_page(l1);
                crate::pmm::free_meta_or_frame(l1);
            }
        }
        if !untyped_pt.contains(pml4) && !crate::pmm::in_boot_untyped(pml4) {
            crate::object::forget_pagetable_page(pml4);
            crate::pmm::free_meta_or_frame(pml4);
        }
    }
}

/// Full physical address for `vaddr` in the L0 table `l0` (TTBR0, T0SZ=16 => 4 KiB
/// granule, 4 levels: L0..L3, VA bits [47:0]). Used by SYS_SUP_READMEM/WRITEMEM.
pub fn probe_paddr(l0: u64, vaddr: u64) -> Option<u64> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    const VALID: u64 = 1;
    const TABLE: u64 = 3; // bits[1:0]==0b11 for a table/last-level descriptor
    unsafe {
        let e0 = core::ptr::read_volatile((l0 as *const u64).add(i0));
        if e0 & VALID == 0 { return None; }
        let t1 = (e0 & 0x0000_FFFF_FFFF_F000) as *const u64;
        let e1 = core::ptr::read_volatile(t1.add(i1));
        if e1 & VALID == 0 { return None; }
        if e1 & TABLE != TABLE { // 1 GiB block
            return Some((e1 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3fff_ffff));
        }
        let t2 = (e1 & 0x0000_FFFF_FFFF_F000) as *const u64;
        let e2 = core::ptr::read_volatile(t2.add(i2));
        if e2 & VALID == 0 { return None; }
        if e2 & TABLE != TABLE { // 2 MiB block
            return Some((e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff));
        }
        let t3 = (e2 & 0x0000_FFFF_FFFF_F000) as *const u64;
        let e3 = core::ptr::read_volatile(t3.add(i3));
        if e3 & VALID == 0 { return None; }
        Some((e3 & 0x0000_FFFF_FFFF_F000) | (vaddr & 0xfff))
    }
}

pub fn unmap_va(root: u64, vaddr: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
        // Huge/block leaves first: 1 GiB block at L1, 2 MiB block at L2.
        let i0 = ((va >> 39) & 0x1ff) as usize;
        let i1 = ((va >> 30) & 0x1ff) as usize;
        let i2 = ((va >> 21) & 0x1ff) as usize;
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        if (e1 & D_TABLE) != D_TABLE {
            write_entry(l1, i1, 0);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return false; }
        if (e2 & D_TABLE) != D_TABLE {
            write_entry(l2, i2, 0);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l3 = e2 & 0x0000_FFFF_FFFF_F000;
        let i3 = ((va >> 12) & 0x1ff) as usize;
        let e = read_entry(l3, i3);
        if e & D_VALID == 0 { return false; }
        write_entry(l3, i3, 0);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

/// Change leaf permissions for `vaddr` (perms uses the arch-neutral PTE_* bits).
pub fn protect_va(root: u64, vaddr: u64, flags: u64) -> bool {
    let va = vaddr & !0xfff;
    unsafe {
        let i0 = ((va >> 39) & 0x1ff) as usize;
        let i1 = ((va >> 30) & 0x1ff) as usize;
        let i2 = ((va >> 21) & 0x1ff) as usize;
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        // 1 GiB block.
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
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return false; }
        // 2 MiB block.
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
        let l3 = e2 & 0x0000_FFFF_FFFF_F000;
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

/// Unmap every leaf whose physical backing overlaps `[frame, frame+size)`.
/// Returns the number of leaf mappings cleared.
pub fn unmap_frame_sized(pml4: u64, frame: u64, size: u64) -> usize {
    let sz = if size < PAGE { PAGE } else { size };
    let lo = frame & !0xfff;
    let hi = lo + sz;
    let mut cleared = 0usize;
    unsafe {
        for i0 in 0..256usize {
            if i0 == 0 { continue; }
            let e0 = read_entry(pml4, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = e0 & 0x0000_FFFF_FFFF_F000;
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 { continue; }
                if (e1 & D_TABLE) != D_TABLE {
                    let base = e1 & 0x0000_FFFF_C000_0000;
                    if lo < base + 0x4000_0000 && hi > base { write_entry(l1, i1, 0); cleared += 1; }
                    continue;
                }
                let l2 = e1 & 0x0000_FFFF_FFFF_F000;
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 { continue; }
                    if (e2 & D_TABLE) != D_TABLE {
                        let base = e2 & 0x0000_FFFF_FFE0_0000;
                        if lo < base + 0x20_0000 && hi > base { write_entry(l2, i2, 0); cleared += 1; }
                        continue;
                    }
                    let l3 = e2 & 0x0000_FFFF_FFFF_F000;
                    for i3 in 0..512usize {
                        let e3 = read_entry(l3, i3);
                        if e3 & D_VALID == 0 { continue; }
                        let base = e3 & 0x0000_FFFF_FFFF_F000;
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

/// Explicitly split the huge block covering `vaddr` one level (2 MiB block ->
/// 512 x 4 KiB pages, 1 GiB block -> 512 x 2 MiB blocks), preserving backing
/// and permissions. Returns false when no block leaf exists there.
pub fn split_huge(root: u64, vaddr: u64) -> bool {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return false; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return false; }
        if (e1 & D_TABLE) != D_TABLE {
            // 1 GiB block -> L2 table of 512 x 2 MiB blocks.
            let base = e1 & 0x0000_FFFF_C000_0000;
            let perm = e1 & !0x0000_FFFF_FFFF_F000;
            let l2 = match alloc_frame() { Some(t) => t, None => return false };
            zero_table(l2);
            for i in 0..512usize {
                let pa = base + (i as u64) * 0x20_0000;
                write_entry(l2, i, pa | perm | D_VALID);
            }
            write_entry(l1, i1, l2 | D_VALID | D_TABLE);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 || (e2 & D_TABLE) == D_TABLE { return false; }
        // 2 MiB block -> L3 table of 512 x 4 KiB pages.
        let base = e2 & 0x0000_FFFF_FFE0_0000;
        let perm = e2 & !0x0000_FFFF_FFFF_F000;
        let l3 = match alloc_frame() { Some(t) => t, None => return false };
        zero_table(l3);
        for i in 0..512usize {
            let pa = base + (i as u64) * PAGE;
            write_entry(l3, i, pa | perm | D_VALID | D_TABLE);
        }
        write_entry(l2, i2, l3 | D_VALID | D_TABLE);
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
        true
    }
}

/// Physical address of a USER-accessible mapping for `vaddr` (with offset), or
/// None if unmapped, supervisor-only, or (when `write`) read-only.
pub fn probe_user_paddr(root: u64, vaddr: u64, write: bool) -> Option<u64> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let e1 = read_entry(e0 & 0x0000_FFFF_FFFF_F000, i1);
        if e1 & D_VALID == 0 { return None; }
        let (d, size) = if (e1 & D_TABLE) != D_TABLE {
            (e1, 0x4000_0000u64)
        } else {
            let e2 = read_entry(e1 & 0x0000_FFFF_FFFF_F000, i2);
            if e2 & D_VALID == 0 { return None; }
            if (e2 & D_TABLE) != D_TABLE {
                (e2, 0x20_0000u64)
            } else {
                let e3 = read_entry(e2 & 0x0000_FFFF_FFFF_F000, i3);
                if e3 & D_VALID == 0 { return None; }
                (e3, PAGE)
            }
        };
        if d & D_AP_USER == 0 { return None; }
        if write && d & (1 << 7) != 0 { return None; }
        let _ = size;
        probe_paddr(root, vaddr)
    }
}

/// Map a user (EL0) page at `vaddr` -> `paddr`, splitting the covering L1 block into
/// a table if needed. Intended for a VA region that is currently an unused 1 GiB
/// device block (e.g. 0x8000_0000 = L1 index 2), so replacing that block loses no
/// live mapping. Installs an L1->L2->L3 path and a normal, EL0-RWX leaf.
pub fn map_user_low(root: u64, vaddr: u64, paddr: u64) -> Option<()> {
    map_page_alloc(root, vaddr, paddr, PTE_PRESENT | PTE_USER);
    Some(())
}

/// Map a user (EL0) page with explicit execute permission (W^X): `exec=false`
/// installs UXN|PXN (non-executable data/stack), `exec=true` allows EL0
/// execution. Used by the EL0 image/stack builder.
pub fn map_user_ex(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool) -> Option<()> {
    let mut flags = PTE_PRESENT | PTE_USER;
    if write { flags |= PTE_WRITE; }
    if !exec { flags |= PTE_NX; }
    map_page_alloc(root, vaddr, paddr, flags);
    Some(())
}

/// Map a device MMIO page into a user space with explicit write permission.
/// AP[2] (bit 7) set = EL0 read-only; clear = read/write.
pub fn map_device_user_rw(pml4: u64, vaddr: u64, paddr: u64, write: bool) -> bool {
    map_device_user_attrs(pml4, vaddr, paddr, write, false, 0)
}

/// seL4 `makeUserPTE` for device frames: attributes come from the VMAttributes
/// word (Cacheable=bit0, Parity=bit1, ExecuteNever=bit2). Without Cacheable the
/// page is Device-nGnRnE (uncached), matching seL4's NormalMemory-only cache
/// bit.
pub fn map_device_user_attrs(pml4: u64, vaddr: u64, paddr: u64, write: bool, exec: bool, attrs: u64) -> bool {
    let cacheable = attrs & crate::abi::vm_attr::CACHEABLE != 0;
    let mut flags = PTE_PRESENT | PTE_USER;
    if !exec || attrs & crate::abi::vm_attr::EXECUTE_NEVER != 0 { flags |= PTE_NX; }
    if write { flags |= PTE_WRITE; }
    if !cacheable { flags |= PTE_DEVICE; }
    let ok = map_page(pml4, vaddr, paddr, flags);
    if ok {
        unsafe { core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack)); }
    }
    ok
}

/// Walk the page tables and return the physical address backing `vaddr`, or
/// None when unmapped. Used by ARMVSpace cache maintenance (seL4 resolves the
/// VA and acts on the mapped frame's PA).
/// Resolve the leaf mapped at `vaddr`: returns (physical address, leaf size in
/// bytes, writable). seL4 lookupPTSlot + vmRightsFromPTE for cache ops.
pub fn resolve_leaf(root: u64, vaddr: u64) -> Option<(u64, u64, bool)> {
    if root == 0 { return None; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    unsafe {
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { return None; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return None; }
        if (e1 & D_TABLE) != D_TABLE {
            let pa = (e1 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3fff_ffff);
            return Some((pa, 0x4000_0000, e1 & (1 << 7) == 0));
        }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return None; }
        if (e2 & D_TABLE) != D_TABLE {
            let pa = (e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff);
            return Some((pa, 0x20_0000, e2 & (1 << 7) == 0));
        }
        let l3 = e2 & 0x0000_FFFF_FFFF_F000;
        let e3 = read_entry(l3, i3);
        if e3 & D_VALID == 0 { return None; }
        let pa = (e3 & 0x0000_FFFF_FFFF_F000) | (vaddr & 0xfff);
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
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 { return None; }
        if (e1 & D_TABLE) != D_TABLE { return Some((e1 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3fff_ffff)); }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        let e2 = read_entry(l2, i2);
        if e2 & D_VALID == 0 { return None; }
        if (e2 & D_TABLE) != D_TABLE { return Some((e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff)); }
        let l3 = e2 & 0x0000_FFFF_FFFF_F000;
        let e3 = read_entry(l3, i3);
        if e3 & D_VALID == 0 { return None; }
        Some((e3 & 0x0000_FFFF_FFFF_F000) | (vaddr & 0xfff))
    }
}
