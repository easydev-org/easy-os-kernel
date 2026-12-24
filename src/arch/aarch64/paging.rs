//! aarch64 4-level page tables (4 KiB granule, 48-bit VA). Same API as x86 paging.rs
//! so the shared core (object/sched/syscall) is unchanged. The "space" handle is the
//! physical address of the L0 table (analogous to x86 CR3).
#![allow(dead_code)]

pub const PAGE: u64 = 4096;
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

pub fn new_kernel_space() -> u64 {
    let l0 = alloc_frame().unwrap_or(0x4A00_0000);
    zero_table(l0);
    let _ = crate::object::register_pagetable_page(l0, 0);
    // Identity-map the low 1 GiB (device) and the 0x4000_0000..1GiB RAM bank (normal)
    // as 1 GiB L1 blocks (matching the mini-kernel's working bring-up).
    let l1 = alloc_frame().unwrap_or(0x4A01_0000);
    zero_table(l1);
    unsafe {
        write_entry(l0, 0, l1 | D_VALID | D_TABLE);
        let mut i = 0usize; let mut pa = 0u64;
        while i < 512 {
            // UXN: EL0 may never execute the supervisor identity map (kernel text
            // is EL1-only). PXN stays clear: the kernel executes from this block.
            let d = if i == 1 { D_ATTR_NORMAL | D_SH_INNER } else { D_ATTR_DEVICE };
            write_entry(l1, i, pa | D_VALID | D_AF | D_UXN | d);
            pa += 0x4000_0000; i += 1;
        }
    }
    l0
}

/// Ensure L0/L1/L2/L3 tables exist for `vaddr`; returns the L3 table phys addr and
/// the L3 index, so a caller can install a leaf descriptor.
unsafe fn walk_to_l3(root: u64, vaddr: u64) -> Option<(u64, usize)> {
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    let i3 = ((vaddr >> 12) & 0x1ff) as usize;
    // L0 -> L1
    let mut e = read_entry(root, i0);
    let l1;
    if e & D_VALID == 0 {
        l1 = alloc_frame()?; zero_table(l1);
        let _ = crate::object::register_pagetable_page(l1, 1);
        write_entry(root, i0, l1 | D_VALID | D_TABLE);
    } else { l1 = e & 0x0000_FFFF_FFFF_F000; }
    // L1 -> L2: REUSE an existing table (valid + D_TABLE). If the slot holds a
    // 1 GiB BLOCK leaf we cannot split it here: return None instead of silently
    // replacing the block with an empty table (which dropped the block mapping).
    e = read_entry(l1, i1);
    let l2;
    if e & D_VALID != 0 && (e & D_TABLE) != 0 {
        l2 = e & 0x0000_FFFF_FFFF_F000;
    } else if e & D_VALID != 0 {
        return None; // block leaf present
    } else {
        l2 = alloc_frame()?; zero_table(l2);
        let _ = crate::object::register_pagetable_page(l2, 2);
        write_entry(l1, i1, l2 | D_VALID | D_TABLE);
    }
    // L2 -> L3: same rule (never wipe a 2 MiB block leaf).
    e = read_entry(l2, i2);
    let l3;
    if e & D_VALID != 0 && (e & D_TABLE) != 0 {
        l3 = e & 0x0000_FFFF_FFFF_F000;
    } else if e & D_VALID != 0 {
        return None; // 2 MiB block leaf present
    } else {
        l3 = alloc_frame()?; zero_table(l3);
        let _ = crate::object::register_pagetable_page(l3, 3);
        write_entry(l2, i2, l3 | D_VALID | D_TABLE);
    }
    Some((l3, i3))
}

/// Map a huge Frame of `size` bytes (4096, 2 MiB, 1 GiB) at `vaddr` -> `paddr`
/// with a single block descriptor (L2 block for 2 MiB, L1 block for 1 GiB) when
/// the target slot is empty. Returns true on success. (seL4 Page_Map for a
/// large frame object.)
pub fn map_page_size(pml4: u64, vaddr: u64, paddr: u64, flags: u64, size: u64) -> bool {
    if size == PAGE {
        map_page(pml4, vaddr, paddr, flags);
        return true;
    }
    if size != 0x20_0000 && size != 0x4000_0000 { return false; }
    if vaddr & (size - 1) != 0 || paddr & (size - 1) != 0 { return false; }
    let i0 = ((vaddr >> 39) & 0x1ff) as usize;
    let i1 = ((vaddr >> 30) & 0x1ff) as usize;
    let i2 = ((vaddr >> 21) & 0x1ff) as usize;
    unsafe {
        // L0 -> L1
        let mut e = read_entry(pml4, i0);
        let l1 = if e & D_VALID == 0 {
            let t = match alloc_frame() { Some(t) => t, None => return false };
            zero_table(t);
            write_entry(pml4, i0, t | D_VALID | D_TABLE);
            t
        } else if (e & D_TABLE) == 0 {
            return false; // L1 block present; refusing implicit split
        } else { e & 0x0000_FFFF_FFFF_F000 };
        if size == 0x4000_0000 {
            e = read_entry(l1, i1);
            if e & D_VALID != 0 { return false; } // slot occupied
            let mut d = (paddr & !0x3fff_ffff) | D_VALID | D_AF | leaf_attr(flags);
            d |= if size == 0x4000_0000 { D_BLOCK } else { 0 };
            if flags & PTE_USER != 0 { d |= D_AP_USER; }
            if flags & PTE_WRITE == 0 { d |= 1 << 7; }
            if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
            write_entry(l1, i1, d);
            core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
            return true;
        }
        // 2 MiB: L1 must point at an L2 table (create if absent).
        e = read_entry(l1, i1);
        let l2 = if e & D_VALID == 0 {
            let t = match alloc_frame() { Some(t) => t, None => return false };
            zero_table(t);
            write_entry(l1, i1, t | D_VALID | D_TABLE);
            t
        } else if (e & D_TABLE) == 0 {
            return false; // 1 GiB block present; refusing implicit split
        } else { e & 0x0000_FFFF_FFFF_F000 };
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

pub fn map_page(pml4: u64, vaddr: u64, paddr: u64, flags: u64) {
    unsafe {
        if let Some((l3, i3)) = walk_to_l3(pml4, vaddr) {
            let mut d = (paddr & !0xfff) | D_VALID | D_AF | leaf_attr(flags) | D_TABLE;
            if flags & PTE_USER != 0 { d |= D_AP_USER; }
            // AP[2] (bit 7) = 1 => read-only at EL0/EL1.
            if flags & PTE_WRITE == 0 { d |= 1 << 7; }
            if flags & PTE_NX != 0 { d |= D_UXN | D_PXN; }
            write_entry(l3, i3, d);
        }
        // NOTE: no per-page full TLB flush here. map_page is called once per page by
        // bulk region maps (a 1 GiB region = 262144 pages); a `tlbi vmalle1` on every
        // page was O(n) full flushes and hung the boot. The bulk mapper
        // (sched::map_region_with_rights) issues ONE flush after its loop.
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
    }
}

pub fn map_identity_range(pml4: u64, from: u64, to: u64) {
    let mut a = from & !0xfff;
    while a < to { map_page(pml4, a, a, PTE_PRESENT | PTE_WRITE); a += PAGE; }
}
pub fn map_mmio(pml4: u64, paddr: u64) { map_page(pml4, paddr, paddr, PTE_PRESENT | PTE_WRITE); }
/// Map a device MMIO page with explicit write permission (DEVICE_MAP must not
/// make a read-only Device cap writable).
pub fn map_mmio_user_rw(pml4: u64, vaddr: u64, paddr: u64, write: bool) { map_device_user_rw(pml4, vaddr, paddr, write); }

pub fn unmap_frame(pml4: u64, frame: u64) -> usize {
    // Walk every leaf under this root (4 KiB pages, 2 MiB L2 blocks and 1 GiB
    // L1 blocks) and clear the entries that map physical `frame` (either an
    // exact 4 KiB page or a huge leaf covering `frame`).
    let want = frame & !0xfff;
    let mut cleared = 0usize;
    unsafe {
        for i0 in 0..512usize {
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
            return true;
        }
        let e0 = read_entry(root, i0);
        if e0 & D_VALID == 0 || e0 & D_TABLE == 0 { return false; }
        let l1 = e0 & 0x0000_FFFF_FFFF_F000;
        if level == 2 {
            if read_entry(l1, i1) & D_VALID != 0 { return false; }
            write_entry(l1, i1, child_pa | D_VALID | D_TABLE);
            return true;
        }
        let e1 = read_entry(l1, i1);
        if e1 & D_VALID == 0 || e1 & D_TABLE == 0 { return false; }
        let l2 = e1 & 0x0000_FFFF_FFFF_F000;
        if level == 3 {
            if read_entry(l2, i2) & D_VALID != 0 { return false; }
            write_entry(l2, i2, child_pa | D_VALID | D_TABLE);
            return true;
        }
        false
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

/// Free the L0..L3 page-table tree of a dying VSpace. Leaf frames are NOT
/// freed here: they are owned by Frame/SharedPage/SharedRegion/Untyped objects
/// (seL4: VSpace does not own mapped frames). Only the table frames (L0 root,
/// L1/L2/L3 tables, skipping L0[0]'s kernel identity map blocks) are released.
pub fn free_user_space(pml4: u64) {
    crate::object::forget_pagetable_pages();
    if pml4 == 0 { return; }
    let owned = crate::object::owned_frame_ranges();
    let clock_frame = crate::clock::phys();
    unsafe {
        for i0 in 0..512usize {
            let e0 = read_entry(pml4, i0);
            if e0 & D_VALID == 0 || (e0 & D_TABLE) == 0 { continue; }
            let l1 = e0 & 0x0000_FFFF_FFFF_F000;
            for i1 in 0..512usize {
                let e1 = read_entry(l1, i1);
                if e1 & D_VALID == 0 { continue; }
                if (e1 & D_TABLE) != D_TABLE { continue; } // 1 GiB block leaf
                let l2 = e1 & 0x0000_FFFF_FFFF_F000;
                for i2 in 0..512usize {
                    let e2 = read_entry(l2, i2);
                    if e2 & D_VALID == 0 { continue; }
                    if (e2 & D_TABLE) != D_TABLE { continue; } // 2 MiB block leaf
                    let l3 = e2 & 0x0000_FFFF_FFFF_F000;
                    // Leaves of L3: free only task-owned (non-object) 4 KiB pages
                    // that the kernel allocated for the image/stack (legacy path).
                    for i3 in 0..512usize {
                        let e3 = read_entry(l3, i3);
                        if e3 & D_VALID == 0 { continue; }
                        let fr = e3 & 0x0000_FFFF_FFFF_F000;
                        if i0 != 0 && fr != clock_frame && !crate::object::frame_in_ranges(&owned, fr) && !crate::pmm::in_boot_untyped(fr) {
                            crate::pmm::free_frame(fr);
                        }
                    }
                    if !crate::object::pagetable_is_untyped_page(l3) { crate::pmm::free_meta_or_frame(l3); }
                }
                if !crate::object::pagetable_is_untyped_page(l2) { crate::pmm::free_meta_or_frame(l2); }
            }
            if !crate::object::pagetable_is_untyped_page(l1) { crate::pmm::free_meta_or_frame(l1); }
        }
        crate::pmm::free_meta_or_frame(pml4);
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
        for i0 in 0..512usize {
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
    unsafe {
        let i0 = ((vaddr >> 39) & 0x1ff) as usize;
        let i1 = ((vaddr >> 30) & 0x1ff) as usize;
        let i2 = ((vaddr >> 21) & 0x1ff) as usize;
        let i3 = ((vaddr >> 12) & 0x1ff) as usize;
        // L0 -> L1 (should already point to a table from new_kernel_space)
        let mut e = read_entry(root, i0);
        let l1 = if e & D_VALID == 0 {
            let t = alloc_frame()?; zero_table(t);
            write_entry(root, i0, t | D_VALID | D_TABLE); t
        } else { e & 0x0000_FFFF_FFFF_F000 };
        // L1: replace block at i1 with a fresh table (the block was an unused device 1GiB).
        e = read_entry(l1, i1);
        let l2 = if e & D_VALID != 0 && (e & D_TABLE) != 0 { e & 0x0000_FFFF_FFFF_F000 }
                 else { let t = alloc_frame()?; zero_table(t); write_entry(l1, i1, t | D_VALID | D_TABLE); t };
        // L2 -> L3
        e = read_entry(l2, i2);
        let l3 = if e & D_VALID != 0 && (e & D_TABLE) != 0 { e & 0x0000_FFFF_FFFF_F000 }
                 else { let t = alloc_frame()?; zero_table(t); write_entry(l2, i2, t | D_VALID | D_TABLE); t };
        // Leaf: normal, AF, inner-shareable, EL0 RW (AP=01), executable (no UXN/PXN).
        let d = (paddr & !0xfff) | D_VALID | D_AF | D_ATTR_NORMAL | D_SH_INNER | D_TABLE | D_AP_USER;
        write_entry(l3, i3, d);
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
        Some(())
    }
}

/// Map a user (EL0) page with explicit execute permission (W^X): `exec=false`
/// installs UXN|PXN (non-executable data/stack), `exec=true` allows EL0
/// execution. Used by the EL0 image/stack builder.
pub fn map_user_ex(root: u64, vaddr: u64, paddr: u64, write: bool, exec: bool) -> Option<()> {
    // Reuse map_user_low's walk by mapping RWX, then protect the leaf.
    map_user_low(root, vaddr, paddr)?;
    let mut flags = PTE_PRESENT | PTE_USER;
    if write { flags |= PTE_WRITE; }
    if !exec { flags |= PTE_NX; }
    if protect_va(root, vaddr, flags) { Some(()) } else { None }
}

/// Map a device MMIO page into a user space with explicit write permission.
/// AP[2] (bit 7) set = EL0 read-only; clear = read/write.
pub fn map_device_user_rw(pml4: u64, vaddr: u64, paddr: u64, write: bool) {
    map_device_user_attrs(pml4, vaddr, paddr, write, 0);
}

/// seL4 `makeUserPTE` for device frames: attributes come from the VMAttributes
/// word (Cacheable=bit0, Parity=bit1, ExecuteNever=bit2). Without Cacheable the
/// page is Device-nGnRnE (uncached), matching seL4's NormalMemory-only cache
/// bit.
pub fn map_device_user_attrs(pml4: u64, vaddr: u64, paddr: u64, write: bool, attrs: u64) {
    let cacheable = attrs & crate::abi::vm_attr::CACHEABLE != 0;
    let attr_idx = if cacheable { D_ATTR_NORMAL } else { D_ATTR_DEVICE };
    unsafe {
        if let Some((l3, i3)) = walk_to_l3(pml4, vaddr) {
            let mut d = (paddr & !0xfff) | D_VALID | D_AF | attr_idx | D_TABLE | D_AP_USER;
            if attrs & crate::abi::vm_attr::EXECUTE_NEVER != 0 { d |= D_UXN | D_PXN; }
            else { d |= D_UXN | D_PXN; } // device memory is never executable
            if !write { d |= 1 << 7; }
            write_entry(l3, i3, d);
        }
        core::arch::asm!("dsb sy", "isb", "tlbi vmalle1", "dsb sy", "isb", options(nomem, nostack));
    }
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
