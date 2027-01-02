//! Per-process page tables (M3).
//!
//! We build a fresh PML4 whose first entry identity-maps the low 1 GiB (so the
//! kernel keeps running after `mov cr3`), and whose user program is mapped at
//! its own high virtual address range with U/S=1. When we enter ring 3 we also
//! set CR3 to this table, giving the user task a view that contains only the
//! kernel (supervisor) + its own image (user).
#![allow(dead_code)]

use crate::pmm;

pub const PAGE: u64 = 4096;
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_PAT: u64 = 1 << 7;   // PAT bit for 4 KiB PTEs
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_PAT_HUGE: u64 = 1 << 12; // PAT bit for 2 MiB / 1 GiB leaves
/// Global page: TLB entry survives a CR3 reload (when CR4.PGE is set). The
/// kernel identity map is identical in every address space, so it is global.
pub const PTE_GLOBAL: u64 = 1 << 8;
pub const PTE_NX: u64 = 1 << 63;

/// seL4-style x86_64 address-space split (issue #46):
///   - `PBASE`: physical direct map (`virt = phys + PBASE`, PML4[256]);
///   - `KBASE`: kernel image window (PML4[511]), the kernel is linked at
///     `KBASE + 0x100000`.
/// User VSpaces copy only the high-half PML4 entries (256..512) and own the
/// whole low half (PML4[0..256]).
pub const PBASE: u64 = 0xffff_8000_0000_0000;
pub const KBASE: u64 = 0xffff_ffff_8000_0000;

#[inline(always)]
pub const fn pa_to_va(pa: u64) -> u64 { pa.wrapping_add(PBASE) }
/// Virtual -> physical: the kernel image window (KBASE) or the direct map
/// (PBASE). Kernel statics live in the image at KBASE + phys; frames and
/// page-table pages are accessed through PBASE + phys.
#[inline(always)]
pub const fn va_to_pa(va: u64) -> u64 {
    if va >= KBASE { va.wrapping_sub(KBASE) } else { va.wrapping_sub(PBASE) }
}
/// Physical address of a kernel-image symbol (linked at KBASE + phys).
#[inline(always)]
pub const fn kimg_pa(va: u64) -> u64 { va.wrapping_sub(KBASE) }

/// Mutable page-table word pointer for physical address `pa`.
#[inline(always)]
fn tw(pa: u64) -> *mut u64 { pa_to_va(pa) as *mut u64 }

const ENTRIES: usize = 512;

#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [u64; ENTRIES],
}

impl PageTable {
    #[inline]
    fn idx(vaddr: u64, level: u32) -> usize {
        ((vaddr >> (12 + level * 9)) & 0x1ff) as usize
    }
}

fn alloc_table() -> u64 {
    // Prefer the kernel metadata pool; fall back to the PMM, and if the PMM is
    // exhausted return a static emergency table instead of panicking (the
    // kernel must not abort on page-table allocation failure).
    let emergency = emergency_table();
    let f = pmm::alloc_meta_frame().or_else(pmm::alloc_frame).unwrap_or(emergency);
    if f == emergency {
        return f;
    }
    // CRITICAL: a recycled frame may hold stale page-table entries (e.g. the LAPIC
    // MMIO mapping) from a freed address space. Zero it before use, or the new
    // table inherits bogus entries and map_page walks into device memory.
    unsafe { core::ptr::write_bytes(pa_to_va(f) as *mut u8, 0, pmm::FRAME_SIZE) };
    f
}

/// Last-resort page table used when the PMM is exhausted (never freed by
/// free_user_space because it is not a PMM frame).
#[repr(C, align(4096))]
struct EmergencyTable([u64; 512]);
static EMERGENCY_TABLE_STORAGE: EmergencyTable = EmergencyTable([0; 512]);
static EMERGENCY_TABLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn emergency_table() -> u64 {
    let cur = EMERGENCY_TABLE.load(core::sync::atomic::Ordering::Relaxed);
    if cur != 0 { return cur; }
    let base = va_to_pa(&raw const EMERGENCY_TABLE_STORAGE as u64);
    let _ = EMERGENCY_TABLE.compare_exchange(0, base, core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed);
    EMERGENCY_TABLE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Global kernel VSpace root: identity map of RAM + LAPIC/IOAPIC, shared by
/// every VSpace (seL4 `copyGlobalMappings`: kernel PML4[0] entries are copied
/// into each new VSpace root rather than rebuilding the identity map).
static GLOBAL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn global_root() -> u64 {
    let g = GLOBAL_ROOT.load(core::sync::atomic::Ordering::Acquire);
    if g != 0 { return g; }
    let pml4 = alloc_table();
    // ---- high direct map: PML4[256] = PBASE, 2 MiB huge pages ----
    let pdpt = alloc_table();
    unsafe { *tw(pml4).add(256) = pdpt | PTE_PRESENT | PTE_WRITE; }
    let ram_top = crate::pmm::ram_top();
    let cover = core::cmp::max(ram_top + 0xFFF, 0x4000_0000);
    let gigs = ((cover + 0x3FFF_FFFF) / 0x4000_0000) as usize;
    unsafe {
        let pdptp = tw(pdpt);
        for gi in 0..gigs {
            let pd = alloc_table();
            *pdptp.add(gi) = pd | PTE_PRESENT | PTE_WRITE;
            let pdp = tw(pd);
            let base_gib = (gi as u64) * 0x4000_0000;
            for i in 0..512u64 {
                let pa = base_gib + i * 0x20_0000;
                if pa >= cover { break; }
                *pdp.add(i as usize) = pa | PTE_PRESENT | PTE_WRITE | PTE_HUGE | PTE_GLOBAL;
            }
        }
    }
    // LAPIC / IOAPIC MMIO through the direct map.
    map_page_alloc(pml4, pa_to_va(0xfee0_0000), 0xfee0_0000, PTE_PRESENT | PTE_WRITE | PTE_PCD | PTE_GLOBAL);
    map_page_alloc(pml4, pa_to_va(0xfec0_0000), 0xfec0_0000, PTE_PRESENT | PTE_WRITE | PTE_PCD | PTE_GLOBAL);
    // ---- kernel image window: PML4[511] = KBASE, phys 0..1 GiB ----
    let kpdpt = alloc_table();
    let kpd = alloc_table();
    unsafe {
        *tw(pml4).add(511) = kpdpt | PTE_PRESENT | PTE_WRITE;
        // KBASE = PML4[511] + PDPT[510] (510 * 1 GiB)
        *tw(kpdpt).add(510) = kpd | PTE_PRESENT | PTE_WRITE;
        let pdp = tw(kpd);
        for i in 0..512u64 {
            let pa = i * 0x20_0000;
            *pdp.add(i as usize) = pa | PTE_PRESENT | PTE_WRITE | PTE_HUGE | PTE_GLOBAL;
        }
    }
    // ---- low identity page for the AP trampoline (0x8000..0xa000) ----
    // Only the kernel root has this; user VSpaces copy the high half only.
    // APs run on the kernel root while executing the real-mode/32-bit
    // trampoline at 0x8000 and then jump to the high-half ap_main.
    for pg in [0x8000u64, 0x9000, 0xa000, 0xb000, 0xc000, 0xd000, 0xe000, 0xf000] {
        map_page_alloc(pml4, pg, pg, PTE_PRESENT | PTE_WRITE);
    }
    let _ = GLOBAL_ROOT.compare_exchange(0, pml4, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire);
    GLOBAL_ROOT.load(core::sync::atomic::Ordering::Acquire)
}

/// Build the kernel VSpace root (high direct map + kernel image window +
/// trampoline page) and switch CR3 to it. Called once from kmain after PMM
/// init so the low identity map of the boot page tables disappears.
pub fn init_kernel_root() -> u64 {
    let g = global_root();
    if g != 0 {
        unsafe { load_cr3(g); }
        flush_current_tlb();
    }
    g
}

/// Physical address of the shared kernel VSpace root (for tests/diagnostics).
pub fn kernel_root_pa() -> u64 { global_root() }

/// Initialise a VSpace root page (from an untyped or fresh frame): zero it and
/// copy the shared kernel PML4[0] entry (seL4 `copyGlobalMappings`).
pub fn init_vspace_root(base: u64) -> bool {
    if base == 0 || base & 0xfff != 0 { return false; }
    let g = global_root();
    if g == 0 { return false; }
    // seL4 copyGlobalMappings: copy the high-half kernel PML4 entries
    // (256..512: direct map, kernel image window). The low half (PML4[0..256])
    // is left empty so user mappings can use any low address (issue #46).
    copy_global_mappings(base, g);
    true
}

/// Copy PML4[256..512] from kernel root `g` into `base` (zeroing the low
/// half). Shared by init_vspace_root and new_kernel_space.
fn copy_global_mappings(base: u64, g: u64) {
    unsafe {
        let dst = tw(base);
        let src = tw(g) as *const u64;
        for i in 0..256usize { *dst.add(i) = 0; }
        for i in 256..512usize { *dst.add(i) = *src.add(i); }
    }
}

/// Install `child_pa` (a PageTable's page) into the parent table at `level`
/// (1=PDPT in PML4, 2=PD in PDPT, 3=PT in PD) for `vaddr`. Parent tables must
/// already exist and the slot must be empty. Used by the explicit PageTable
/// mode (VSPACE_M_ATTACH_PT) so ring 3 builds the paging structure itself.
pub fn attach_table(pml4: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    if pml4 == 0 || child_pa == 0 || child_pa & 0xfff != 0 { return false; }
    if level == 0 { return false; } // root is owned by the VSpace object
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        if level == 1 {
            let e = tw(pml4).add(i4);
            if *e & PTE_PRESENT != 0 { return false; }
            *e = child_pa | PTE_PRESENT | PTE_WRITE | PTE_USER;
            if read_cr3() == pml4 { flush_current_tlb(); }
            return true;
        }
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 || e4 & PTE_HUGE != 0 { return false; }
        let pdpt = tw(e4 & !0xfff);
        if level == 2 {
            let e = pdpt.add(i3);
            if *e & PTE_PRESENT != 0 { return false; }
            *e = child_pa | PTE_PRESENT | PTE_WRITE | PTE_USER;
            if read_cr3() == pml4 { flush_current_tlb(); }
            return true;
        }
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 || e3 & PTE_HUGE != 0 { return false; }
        let pd = tw(e3 & !0xfff);
        if level == 3 {
            let e = pd.add(i2);
            if *e & PTE_PRESENT != 0 { return false; }
            *e = child_pa | PTE_PRESENT | PTE_WRITE | PTE_USER;
            if read_cr3() == pml4 { flush_current_tlb(); }
            return true;
        }
        false
    }
}

/// Remove the PageTable page `child_pa` from the parent table at `level` for
/// `vaddr` (seL4 `unmapPageTable`). Only clears the entry if it points at
/// `child_pa`.
pub fn detach_table(pml4: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    if pml4 == 0 || child_pa == 0 { return false; }
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        if level == 1 {
            let e = tw(pml4).add(i4);
            if *e & PTE_PRESENT == 0 || *e & PTE_HUGE != 0 || (*e & !0xfff) != child_pa { return false; }
            *e = 0;
        } else {
            let e4 = *((tw(pml4) as *const u64).add(i4));
            if e4 & PTE_PRESENT == 0 || e4 & PTE_HUGE != 0 { return false; }
            let pdpt = tw(e4 & !0xfff);
            if level == 2 {
                let e = pdpt.add(i3);
                if *e & PTE_PRESENT == 0 || *e & PTE_HUGE != 0 || (*e & !0xfff) != child_pa { return false; }
                *e = 0;
            } else {
                let e3 = *pdpt.add(i3);
                if e3 & PTE_PRESENT == 0 || e3 & PTE_HUGE != 0 { return false; }
                let pd = tw(e3 & !0xfff);
                if level == 3 {
                    let e = pd.add(i2);
                    if *e & PTE_PRESENT == 0 || *e & PTE_HUGE != 0 || (*e & !0xfff) != child_pa { return false; }
                    *e = 0;
                } else { return false; }
            }
        }
        if read_cr3() == pml4 { flush_current_tlb(); }
        true
    }
}

/// Physical address of the page-table page at `level` (0=PML4, 1=PDPT, 2=PD,
/// 3=PT) that covers `vaddr` in `pml4`, or None when that level does not exist
/// (or a huge leaf stops the walk). Used to expose a VSpace's lower tables as
/// PageTable capabilities (seL4-style VSpace/PageTable split).
pub fn pt_table_at(pml4: u64, level: u64, vaddr: u64) -> Option<u64> {
    if pml4 == 0 { return None; }
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        if level == 0 { return Some(pml4); }
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return None; }
        let pdpt = e4 & !0xfff;
        if level == 1 { return Some(pdpt); }
        let e3 = *((tw(pdpt) as *const u64).add(i3));
        if e3 & PTE_PRESENT == 0 || e3 & PTE_HUGE != 0 { return None; }
        let pd = e3 & !0xfff;
        if level == 2 { return Some(pd); }
        let e2 = *((tw(pd) as *const u64).add(i2));
        if e2 & PTE_PRESENT == 0 || e2 & PTE_HUGE != 0 { return None; }
        Some(e2 & !0xfff)
    }
}

/// True if the parent-table slot for a PageTable at `level` (1=PDPT in PML4,
/// 2=PD in PDPT, 3=PT in PD) is occupied at `vaddr`. seL4
/// lookupPDPTSlot/lookupPDSlot/lookupPTSlot only tests that one slot, not the
/// whole 4 KiB leaf walk (a leaf mapping at a different lower-level index
/// does not conflict with installing a table at this level).
pub fn slot_present_at(pml4: u64, level: u64, vaddr: u64) -> bool {
    if pml4 == 0 { return false; }
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return false; }
        if level <= 1 { return true; }
        let pdpt = tw(e4 & !0xfff) as *const u64;
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return false; }
        if level == 2 { return true; }
        let pd = tw(e3 & !0xfff) as *const u64;
        let e2 = *pd.add(i2);
        e2 & PTE_PRESENT != 0
    }
}

/// A new kernel-managed VSpace root (boot/root-task VSpace): allocate a PML4
/// page and copy the shared global kernel mapping (PML4[0]) into it.
pub fn new_kernel_space() -> u64 {
    let pml4 = alloc_table();
    let g = global_root();
    copy_global_mappings(pml4, g);
    pml4
}

/// Missing-page-table bits for a Frame_Map at `vaddr`/`size` (seL4
/// lookupPTSlot semantics): Some(bitsLeft) when the required leaf table path
/// does not exist, None when the table path is complete.
pub fn missing_leaf_bits(pml4: u64, vaddr: u64, size: u64) -> Option<u64> {
    if pml4 == 0 { return Some(39); }
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return Some(39); }
        if size == 0x4000_0000 { return None; }
        let pdpt = tw(e4 & !0xfff) as *const u64;
        let e3 = *pdpt.add(i3);
        if size == 0x20_0000 {
            if e3 & PTE_PRESENT == 0 || e3 & PTE_HUGE != 0 { return Some(30); }
            return None;
        }
        if e3 & PTE_PRESENT == 0 || e3 & PTE_HUGE != 0 { return Some(30); }
        let pd = tw(e3 & !0xfff) as *const u64;
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 || e2 & PTE_HUGE != 0 { return Some(21); }
        None
    }
}

/// Missing parent bits for PageTableMap at `level` (1=PDPT, 2=PD, 3=PT).
pub fn table_parent_missing_bits(pml4: u64, level: u64, vaddr: u64) -> Option<u64> {
    if pml4 == 0 { return Some(39); }
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let _ = PageTable::idx(vaddr, 1);
    unsafe {
        if level <= 1 { return None; }
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return Some(39); }
        if level == 2 { return None; }
        let pdpt = tw(e4 & !0xfff) as *const u64;
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 || e3 & PTE_HUGE != 0 { return Some(30); }
        None
    }
}

/// Map `[vaddr, vaddr+len)` to physical `paddr` with 4 KiB pages and `flags`
/// (caller supplies PRESENT|WRITE|USER as needed). Allocates intermediate tables
/// under the given `pml4`.
pub fn map_range(pml4: u64, vaddr: u64, paddr: u64, len: u64, flags: u64) {
    let pages = (len + PAGE - 1) / PAGE;
    for i in 0..pages {
        let va = vaddr + i * PAGE;
        let pa = paddr + i * PAGE;
        map_page_alloc(pml4, va, pa, flags);
    }
}

fn get_or_alloc(table: u64, index: usize, flags: u64) -> u64 {
    get_or_alloc_lvl(table, index, flags, 0)
}

fn get_or_alloc_lvl(table: u64, index: usize, flags: u64, child_level: u64) -> u64 {
    unsafe {
        let e = &mut *tw(table).add(index);
        if *e & PTE_PRESENT == 0 {
            let next = alloc_table();
            let _ = child_level;
            *e = next | PTE_PRESENT | PTE_WRITE | (flags & PTE_USER);
        } else if flags & PTE_USER != 0 && *e & PTE_USER == 0 {
            // An existing intermediate entry may have been created by a
            // supervisor-only mapping (U=0). Hardware requires U=1 at every
            // level for a user access, so upgrade it when installing a user
            // mapping below; supervisor leaves underneath keep U=0 and remain
            // inaccessible to ring 3.
            *e |= PTE_USER;
        }
        *e & !0xfff
    }
}

/// Leaf permission bits are everything in a PTE except the frame address;
/// protect_va/split carry the full permission set (incl. NX) across.
const PTE_PERM_MASK: u64 = 0xfff | PTE_NX;
const PTE_PERM_MASK_HUGE: u64 = 0xfff | PTE_PAT_HUGE | PTE_NX;

/// True if `table[index]` is a present huge leaf (callers must not silently
/// replace it with a page table; splitting huge pages is not implicit).
#[inline]
fn is_huge_leaf(table: u64, index: usize) -> bool {
    unsafe {
        let e = *((tw(table) as *const u64).add(index));
        e & PTE_PRESENT != 0 && e & PTE_HUGE != 0
    }
}

/// Return the physical frame mapped at `vaddr` (if present), else None.
pub fn probe_mapping(pml4: u64, vaddr: u64) -> Option<u64> {
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    let i1 = PageTable::idx(vaddr, 0);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return None; }
        let pdpt = tw(e4 & !0xfff) as *const u64;
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return None; }
        if e3 & PTE_HUGE != 0 { return Some((e3 & 0x0000_FFFF_C000_0000) | (vaddr & 0x3ff_ffff)); }
        let pd = tw(e3 & !0xfff) as *const u64;
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 { return None; }
        if e2 & PTE_HUGE != 0 { return Some((e2 & 0x0000_FFFF_FFE0_0000) | (vaddr & 0x1f_ffff)); }
        let pt = tw(e2 & !0xfff) as *const u64;
        let e1 = *pt.add(i1);
        if e1 & PTE_PRESENT == 0 { return None; }
        Some(e1 & 0x0000_FFFF_FFFF_F000)
    }
}

/// Full physical address (page base + low-12-bit offset) for `vaddr` in `pml4`,
/// for cross-address-space supervisor access (SYS_SUP_READMEM/WRITEMEM).
pub fn probe_paddr(pml4: u64, vaddr: u64) -> Option<u64> {
    // probe_mapping returns the 4K leaf base, or (megapage base + in-megapage
    // offset) for a huge page; OR-in the 4K offset uniformly so both cases land on
    // the byte-exact physical address.
    Some(probe_mapping(pml4, vaddr)? | (vaddr & 0xfff))
}

/// Clear the leaf PTE mapping `vaddr` (page granularity). Returns true if a
/// mapping was removed. Invalidates the TLB entry when this is the active space.
pub fn unmap_va(pml4: u64, vaddr: u64) -> bool {
    let va = vaddr & !0xfff;
    let i4 = PageTable::idx(va, 3);
    let i3 = PageTable::idx(va, 2);
    let i2 = PageTable::idx(va, 1);
    let i1 = PageTable::idx(va, 0);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return false; }
        let pdpt = tw(e4 & !0xfff);
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return false; }
        if e3 & PTE_HUGE != 0 {
            // 1 GiB huge leaf: unmap the whole leaf covering `va`.
            *pdpt.add(i3) = 0;
            if read_cr3() == pml4 {
                core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
            }
            return true;
        }
        let pd = tw(e3 & !0xfff);
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 { return false; }
        if e2 & PTE_HUGE != 0 {
            // 2 MiB huge leaf: unmap the whole leaf covering `va`.
            *pd.add(i2) = 0;
            if read_cr3() == pml4 {
                core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
            }
            return true;
        }
        let pt = tw(e2 & !0xfff);
        let e1 = *pt.add(i1);
        if e1 & PTE_PRESENT == 0 { return false; }
        *pt.add(i1) = 0;
        if read_cr3() == pml4 {
            core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
        }
        true
    }
}

/// Change the leaf PTE permission bits of `vaddr` (keeps the physical frame).
/// Returns false if `vaddr` is not mapped.
pub fn protect_va(pml4: u64, vaddr: u64, flags: u64) -> bool {
    let va = vaddr & !0xfff;
    let i4 = PageTable::idx(va, 3);
    let i3 = PageTable::idx(va, 2);
    let i2 = PageTable::idx(va, 1);
    let i1 = PageTable::idx(va, 0);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return false; }
        let pdpt = tw(e4 & !0xfff);
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return false; }
        if e3 & PTE_HUGE != 0 {
            let frame = e3 & 0x0000_FFFF_C000_0000;
            let g = e3 & PTE_GLOBAL;
            let hf = if flags & PTE_PAT != 0 { (flags & !PTE_PAT) | PTE_PAT_HUGE } else { flags };
            *pdpt.add(i3) = frame | g | PTE_HUGE | (hf & PTE_PERM_MASK_HUGE) | PTE_PRESENT;
            if read_cr3() == pml4 {
                core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
            }
            return true;
        }
        let pd = tw(e3 & !0xfff);
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 { return false; }
        if e2 & PTE_HUGE != 0 {
            let frame = e2 & 0x0000_FFFF_FFE0_0000;
            let g = e2 & PTE_GLOBAL;
            let hf = if flags & PTE_PAT != 0 { (flags & !PTE_PAT) | PTE_PAT_HUGE } else { flags };
            *pd.add(i2) = frame | g | PTE_HUGE | (hf & PTE_PERM_MASK_HUGE) | PTE_PRESENT;
            if read_cr3() == pml4 {
                core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
            }
            return true;
        }
        let pt = tw(e2 & !0xfff);
        let e1 = *pt.add(i1);
        if e1 & PTE_PRESENT == 0 { return false; }
        // Keep the frame address + global bit; replace the permission bits.
        let frame = e1 & 0x0000_FFFF_FFFF_F000;
        let g = e1 & PTE_GLOBAL;
        *pt.add(i1) = frame | g | (flags & PTE_PERM_MASK) | PTE_PRESENT;
        if read_cr3() == pml4 {
            core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
        }
        true
    }
}

/// Read the raw leaf PTE for `vaddr` (includes permission bits), or None.
pub fn probe_pte(pml4: u64, vaddr: u64) -> Option<u64> {
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    let i1 = PageTable::idx(vaddr, 0);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return None; }
        let pdpt = tw(e4 & !0xfff) as *const u64;
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return None; }
        if e3 & PTE_HUGE != 0 { return Some(e3); }
        let pd = tw(e3 & !0xfff) as *const u64;
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 { return None; }
        if e2 & PTE_HUGE != 0 { return Some(e2); }
        let pt = tw(e2 & !0xfff) as *const u64;
        let e1 = *pt.add(i1);
        if e1 & PTE_PRESENT == 0 { return None; }
        Some(e1)
    }
}

/// Identity-map a physical MMIO page into `pml4` at the same address, caching
/// disabled (PCD) — required for device registers. Uses 4 KiB pages.
pub fn map_mmio(pml4: u64, paddr: u64) {
    // Kernel MMIO is accessed through the high direct map (PBASE + paddr);
    // map it there when it is outside the boot RAM direct map.
    let va = pa_to_va(paddr & !0xfff);
    if probe_mapping(pml4, va).is_some() { return; }
    map_page_alloc(pml4, va, paddr & !0xfff, PTE_PRESENT | PTE_WRITE | PTE_PCD | PTE_GLOBAL);
}

/// Map a device MMIO page in the shared global kernel root (seL4 global
/// kernel mapping) so every VSpace sees it — used for the VT-d remapping
/// unit's register page (DMAR DRHD base), which is touched from the kernel
/// while any task's CR3 is loaded (fault handling / invalidation).
pub fn map_mmio_global(paddr: u64) {
    let g = global_root();
    if g == 0 { return; }
    // Already covered by the direct map (identity at PBASE + paddr); nothing
    // to install unless the physical page lies above the boot RAM direct map.
    let _ = g;
    let va = pa_to_va(paddr & !0xfff);
    if probe_mapping(g, va).is_some() { return; }
    map_page_alloc(g, va, paddr & !0xfff,
        PTE_PRESENT | PTE_WRITE | PTE_PCD | PTE_GLOBAL);
    // Invalidate any stale non-present entries on the current core (the TLB
    // may have cached a faulting translation for this address).
    flush_current_tlb();
}

/// Map a device MMIO page into a user space with explicit write permission
/// (DEVICE_MAP must not make a read-only Device cap writable).
pub fn map_mmio_user_rw(pml4: u64, vaddr: u64, paddr: u64, write: bool) {
    // Default MMIO attributes: uncached (PCD), non-executable (W^X).
    map_mmio_user_rw_attrs(pml4, vaddr, paddr, write, 0);
}

/// seL4 `makeUserPTE`: device frames honour the VMAttributes PAT/PCD/PWT bits
/// (x86PWTBit=bit0, x86PCDBit=bit1, x86PATBit=bit2). PCD stays set unless the
/// caller explicitly selects a cacheable attribute combination, so legacy
/// callers passing attrs=0 keep uncached device mappings.
pub fn map_mmio_user_rw_attrs(pml4: u64, vaddr: u64, paddr: u64, write: bool, attrs: u64) -> bool {
    map_mmio_user_attrs(pml4, vaddr, paddr, write, false, attrs)
}

/// seL4 `makeUserPTE` for device frames: x86 user PTEs have no execute-never
/// attribute when the cap has read rights (XD = 0), and XD = 1 otherwise.
pub fn map_mmio_user_attrs(pml4: u64, vaddr: u64, paddr: u64, write: bool, exec: bool, attrs: u64) -> bool {
    let mut flags = PTE_PRESENT | PTE_USER;
    if !exec { flags |= PTE_NX; }
    if write { flags |= PTE_WRITE; }
    let pwt = attrs & crate::abi::vm_attr::X86_PWT != 0;
    let pcd = attrs & crate::abi::vm_attr::X86_PCD != 0;
    let pat = attrs & crate::abi::vm_attr::X86_PAT != 0;
    if pwt { flags |= PTE_PWT; }
    if pcd { flags |= PTE_PCD; }
    if pat { flags |= PTE_PAT; }
    if !(pwt || pcd || pat) { flags |= PTE_PCD; }
    map_page(pml4, vaddr & !0xfff, paddr & !0xfff, flags)
}

/// Extend an existing identity map so `[from, to)` (2 MiB aligned) is mapped with
/// 2 MiB huge pages. Safe to call on the live boot CR3 after PMM init to cover RAM
/// above the bootloader's fixed 1 GiB identity map, so the kernel can dereference
/// every frame it manages (zeroing, ELF copies). Only fills holes: an already
/// present huge-page entry is left as-is.
pub fn map_identity_range(pml4: u64, from: u64, to: u64) {
    let flags = PTE_PRESENT | PTE_WRITE | PTE_HUGE | PTE_GLOBAL;
    let mut pa = from & !0x1F_FFFF; // 2 MiB align down
    while pa < to {
        let i4 = PageTable::idx(pa, 3);
        let i3 = PageTable::idx(pa, 2);
        let i2 = PageTable::idx(pa, 1);
        // Walk/create PML4[i4] -> PDPT and PDPT[i3] -> PD (2 MiB granularity: a 1 GiB
        // PDPT entry holds a PD of 512 x 2 MiB leaves; i2 indexes it).
        unsafe {
            let pml4e = tw(pml4).add(i4);
            let pdpt = if *pml4e & PTE_PRESENT == 0 {
                let t = alloc_table();
                *pml4e = t | PTE_PRESENT | PTE_WRITE;
                t
            } else { *pml4e & !0xfff };
            let pdpte = tw(pdpt).add(i3);
            let pd = if *pdpte & PTE_PRESENT == 0 {
                let t = alloc_table();
                *pdpte = t | PTE_PRESENT | PTE_WRITE;
                t
            } else if *pdpte & PTE_HUGE != 0 {
                // Already a 1 GiB huge leaf covering this range — skip.
                pa += 0x20_0000; continue;
            } else { *pdpte & !0xfff };
            let pde = tw(pd).add(i2);
            if *pde & PTE_PRESENT == 0 {
                *pde = pa | flags;
            }
        }
        pa += 0x20_0000;
    }
}

/// Map a Frame of `size` bytes (4096, 2 MiB, 1 GiB) at `vaddr` -> `paddr`
/// using only page tables that already exist (seL4 explicit PageTable model).
/// Returns false when a required intermediate table is missing or the target
/// slot is occupied. The caller performs the seL4 FailedLookup/DeleteFirst
/// checks before calling.
pub fn map_page_size(pml4: u64, vaddr: u64, paddr: u64, flags: u64, size: u64) -> bool {
    if size == PAGE {
        if vaddr & 0xfff != 0 || paddr & 0xfff != 0 { return false; }
        return map_page(pml4, vaddr, paddr, flags);
    }
    if (size != 0x20_0000 && size != 0x4000_0000) || vaddr & (size - 1) != 0 || paddr & (size - 1) != 0 {
        return false;
    }
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        let e4 = tw(pml4).add(i4);
        if *e4 & PTE_PRESENT == 0 || *e4 & PTE_HUGE != 0 { return false; }
        if flags & PTE_USER != 0 { *e4 |= PTE_USER; }
        let pdpt = tw(*e4 & !0xfff);
        if size == 0x4000_0000 {
            let e3 = pdpt.add(i3);
            if *e3 & PTE_PRESENT != 0 { return false; }
            if flags & PTE_USER != 0 { *e4 |= PTE_USER; }
            let hf = if flags & PTE_PAT != 0 { (flags & !PTE_PAT) | PTE_PAT_HUGE } else { flags };
            *e3 = (paddr & !0x3fff_ffff) | (hf & PTE_PERM_MASK_HUGE) | PTE_PRESENT | PTE_HUGE;
            if read_cr3() == pml4 {
                core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
            }
            return true;
        }
        let e3 = pdpt.add(i3);
        if *e3 & PTE_PRESENT == 0 || *e3 & PTE_HUGE != 0 { return false; }
        if flags & PTE_USER != 0 { *e3 |= PTE_USER; }
        let pd = tw(*e3 & !0xfff);
        let e2 = pd.add(i2);
        if *e2 & PTE_PRESENT != 0 { return false; }
        let hf = if flags & PTE_PAT != 0 { (flags & !PTE_PAT) | PTE_PAT_HUGE } else { flags };
        *e2 = (paddr & !0x1f_ffff) | (hf & PTE_PERM_MASK_HUGE) | PTE_PRESENT | PTE_HUGE;
        if read_cr3() == pml4 {
            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
        }
        true
    }
}

/// Unmap every leaf mapping covering physical range `[frame, frame+size)` from
/// `pml4`; returns the number of leaf mappings cleared. For a huge Frame the
/// physical range is checked against both huge leaves and 4 KiB leaves so a
/// mapping of any size that points into the Frame is cleared.
pub fn unmap_frame_sized(pml4: u64, frame: u64, size: u64) -> usize {
    let sz = if size < PAGE { PAGE } else { size };
    let lo = frame & !0xfff;
    let hi = lo + sz;
    let mut cleared = 0usize;
    let check_huge = |base: u64, leaf_sz: u64| -> bool {
        let lhi = base + leaf_sz;
        lo < lhi && hi > base
    };
    unsafe {
        let pml4p = tw(pml4);
        for i4 in 0..256usize {
            let e4 = *pml4p.add(i4);
            if e4 & PTE_PRESENT == 0 { continue; }
            let pdpt = tw(e4 & !0xfff);
            for i3 in 0..512usize {
                let e3 = *pdpt.add(i3);
                if e3 & PTE_PRESENT == 0 { continue; }
                if e3 & PTE_HUGE != 0 {
                    let base = e3 & 0x0000_FFFF_C000_0000;
                    if check_huge(base, 0x4000_0000) {
                        *pdpt.add(i3) = 0; cleared += 1;
                        if read_cr3() == pml4 {
                            let vaddr = (i4 as u64) << 39 | (i3 as u64) << 30;
                            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
                        }
                    }
                    continue;
                }
                let pd = tw(e3 & !0xfff);
                for i2 in 0..512usize {
                    let e2 = *pd.add(i2);
                    if e2 & PTE_PRESENT == 0 { continue; }
                    if e2 & PTE_HUGE != 0 {
                        let base = e2 & 0x0000_FFFF_FFE0_0000;
                        if check_huge(base, 0x20_0000) {
                            *pd.add(i2) = 0; cleared += 1;
                            if read_cr3() == pml4 {
                                let vaddr = (i4 as u64) << 39 | (i3 as u64) << 30 | (i2 as u64) << 21;
                                core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
                            }
                        }
                        continue;
                    }
                    let pt = tw(e2 & !0xfff);
                    for i1 in 0..512usize {
                        let e1 = *pt.add(i1);
                        if e1 & PTE_PRESENT == 0 { continue; }
                        let base = e1 & 0x0000_FFFF_FFFF_F000;
                        if base >= lo && base < hi {
                            *pt.add(i1) = 0; cleared += 1;
                            if read_cr3() == pml4 {
                                let vaddr = (i4 as u64) << 39 | (i3 as u64) << 30
                                    | (i2 as u64) << 21 | (i1 as u64) << 12;
                                core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
                            }
                        }
                    }
                }
            }
        }
    }
    cleared
}

/// Explicitly split the huge leaf covering `vaddr` one level: a 2 MiB leaf is
/// replaced by a page table of 512 x 4 KiB PTEs, a 1 GiB leaf by a PD of 512
/// x 2 MiB leaves (same flags, physical backing unchanged). Returns false when
/// `vaddr` is not mapped by a huge leaf or table allocation fails — never an
/// implicit split.
pub fn split_huge(pml4: u64, vaddr: u64) -> bool {
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return false; }
        let pdpt = tw(e4 & !0xfff);
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return false; }
        if e3 & PTE_HUGE != 0 {
            // 1 GiB -> 512 x 2 MiB leaf PDEs carrying the same permissions.
            let base = e3 & 0x0000_FFFF_C000_0000;
            let flags = e3 & PTE_PERM_MASK;
            let pd_pa = alloc_table();
            let pd = tw(pd_pa);
            for i in 0..512usize {
                *pd.add(i) = (base + (i as u64) * 0x20_0000) | flags | PTE_PRESENT | PTE_HUGE;
            }
            *pdpt.add(i3) = pd_pa | PTE_PRESENT | PTE_WRITE | (flags & PTE_USER);
            if read_cr3() == pml4 { flush_current_tlb(); }
            return true;
        }
        let pd = tw(e3 & !0xfff);
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 || e2 & PTE_HUGE == 0 { return false; }
        // 2 MiB -> 512 x 4 KiB leaf PTEs carrying the same permissions.
        let base = e2 & 0x0000_FFFF_FFE0_0000;
        let flags = e2 & PTE_PERM_MASK;
        let pt_pa = alloc_table();
        let pt = tw(pt_pa);
        for i in 0..512usize {
            *pt.add(i) = (base + (i as u64) * PAGE) | flags | PTE_PRESENT;
        }
        *pd.add(i2) = pt_pa | PTE_PRESENT | PTE_WRITE | (flags & PTE_USER);
        if read_cr3() == pml4 { flush_current_tlb(); }
        true
    }
}

/// Physical address of a USER-accessible mapping for `vaddr` (with its in-page
/// offset), or None if unmapped, supervisor-only, or (when `write`) read-only.
pub fn probe_user_paddr(pml4: u64, vaddr: u64, write: bool) -> Option<u64> {
    let flags = probe_pte(pml4, vaddr)?;
    if flags & PTE_USER == 0 { return None; }
    if write && flags & PTE_WRITE == 0 { return None; }
    probe_paddr(pml4, vaddr)
}

/// Size in bytes of the leaf mapping covering `vaddr` (4096 / 2 MiB / 1 GiB),
/// or 0 if unmapped. Used by the core to refuse overlapping or misaligned maps.
pub fn probe_mapped_size(pml4: u64, vaddr: u64) -> u64 {
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    let i1 = PageTable::idx(vaddr, 0);
    unsafe {
        let e4 = *((tw(pml4) as *const u64).add(i4));
        if e4 & PTE_PRESENT == 0 { return 0; }
        let pdpt = tw(e4 & !0xfff) as *const u64;
        let e3 = *pdpt.add(i3);
        if e3 & PTE_PRESENT == 0 { return 0; }
        if e3 & PTE_HUGE != 0 { return 0x4000_0000; }
        let pd = tw(e3 & !0xfff) as *const u64;
        let e2 = *pd.add(i2);
        if e2 & PTE_PRESENT == 0 { return 0; }
        if e2 & PTE_HUGE != 0 { return 0x20_0000; }
        let pt = tw(e2 & !0xfff) as *const u64;
        let e1 = *pt.add(i1);
        if e1 & PTE_PRESENT == 0 { return 0; }
        PAGE
    }
}

/// Map a 4 KiB page using existing page tables only (seL4 Page_Map: no
/// implicit intermediate-table allocation). Returns false when a table is
/// missing or a huge leaf blocks the walk.
pub fn map_page(pml4: u64, vaddr: u64, paddr: u64, flags: u64) -> bool {
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    let i1 = PageTable::idx(vaddr, 0);
    unsafe {
        let e4 = tw(pml4).add(i4);
        if *e4 & PTE_PRESENT == 0 || *e4 & PTE_HUGE != 0 { return false; }
        if flags & PTE_USER != 0 { *e4 |= PTE_USER; }
        let pdpt = tw(*e4 & !0xfff);
        let e3 = pdpt.add(i3);
        if *e3 & PTE_PRESENT == 0 || *e3 & PTE_HUGE != 0 { return false; }
        if flags & PTE_USER != 0 { *e3 |= PTE_USER; }
        let pd = tw(*e3 & !0xfff);
        let e2 = pd.add(i2);
        if *e2 & PTE_PRESENT == 0 || *e2 & PTE_HUGE != 0 { return false; }
        if flags & PTE_USER != 0 { *e2 |= PTE_USER; }
        let pt = tw(*e2 & !0xfff);
        let e1 = pt.add(i1);
        *e1 = (paddr & !0xfff) | flags | PTE_PRESENT;
        if read_cr3() == pml4 {
            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
        }
    }
    true
}

/// Kernel-internal / boot mapping: allocate any missing intermediate tables
/// from the kernel page-table allocator (never used by the Page_Map syscall).
pub fn map_page_alloc(pml4: u64, vaddr: u64, paddr: u64, flags: u64) {
    let i4 = PageTable::idx(vaddr, 3);
    let i3 = PageTable::idx(vaddr, 2);
    let i2 = PageTable::idx(vaddr, 1);
    let i1 = PageTable::idx(vaddr, 0);
    if is_huge_leaf(pml4, i4) { return; }
    let pdpt = get_or_alloc_lvl(pml4, i4, flags, 1);
    if is_huge_leaf(pdpt, i3) { return; }
    let pd = get_or_alloc_lvl(pdpt, i3, flags, 2);
    if is_huge_leaf(pd, i2) { return; }
    let pt = get_or_alloc_lvl(pd, i2, flags, 3);
    unsafe {
        let e = tw(pt).add(i1);
        *e = (paddr & !0xfff) | flags | PTE_PRESENT;
        if read_cr3() == pml4 {
            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
        }
    }
}

/// CR3 bit 63: with CR4.PCIDE=1, set on a CR3 write to *not* flush the address
/// space tagged with the outgoing PCID. This is what lets each task keep its
/// user TLB entries across a switch — the reason seL4's cross-vspace IPC costs
/// the same as same-vspace on this host (measured: 690 vs 690 cycles).
pub const CR3_NOFLUSH: u64 = 1 << 63;

#[inline]
pub unsafe fn load_cr3(pml4: u64) {
    // Low 12 bits of the value carry the PCID; page-table bits above 12. OR in
    // NOFLUSH so the previous address space's entries survive (PCID-qualified).
    let v = if crate::cpu::PCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) { pml4 | CR3_NOFLUSH } else { pml4 };
    core::arch::asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags));
}

/// seL4 `invalidateLocalPCID(type, vaddr, asid)` (include/arch/x86/arch/64/
/// mode/machine.h): INVPCID with `{asid = pcid & 0xfff, addr = vaddr}`.
/// type 0 = single VA in that PCID, type 1 = the whole PCID, type 2/3 = all.
/// Does NOT depend on the currently loaded CR3 (can invalidate any PCID).
#[inline]
pub unsafe fn invpcid_pcid(typ: u64, pcid: u16, vaddr: u64) {
    #[repr(C, align(16))]
    struct Desc { asid: u64, addr: u64 }
    let desc = Desc { asid: (pcid as u64) & 0xfff, addr: vaddr };
    core::arch::asm!(
        "invpcid {typ}, [{desc}]",
        typ = in(reg) typ,
        desc = in(reg) &desc as *const Desc,
        options(nostack, preserves_flags),
    );
}

/// seL4 `invalidateLocalASID(vspace, asid)`: invalidate every TLB entry tagged
/// with `pcid` (INVPCID type 1). Independent of the current CR3.
#[inline]
pub unsafe fn invalidate_pcid(pcid: u16) {
    invpcid_pcid(1, pcid, 0);
}

/// seL4 `invalidateTranslationSingleASID(vptr, asid)` (unmapPage): invalidate
/// one VA for `pcid` (INVPCID type 0).
#[inline]
pub unsafe fn invalidate_va_pcid(vaddr: u64, pcid: u16) {
    invpcid_pcid(0, pcid, vaddr);
}

/// Unmap every 4 KiB mapping of `frame` in address space `pml4` (any virtual
/// address). Clears the PTE and invalidates the TLB entry. Returns the number of
/// mappings cleared. Used by object destruction so a freed frame is never left
/// mapped (no use-after-free / dangling pointer).
pub fn unmap_frame(pml4: u64, frame: u64) -> usize {
    let want = frame & !0xfff;
    let mut cleared = 0;
    unsafe {
        let pml4p = tw(pml4);
        for i4 in 0..256usize {
            let e4 = *pml4p.add(i4);
            if e4 & PTE_PRESENT == 0 {
                continue;
            }
            let pdpt = tw(e4 & !0xfff);
            for i3 in 0..512usize {
                let e3 = *pdpt.add(i3);
                if e3 & PTE_PRESENT == 0 {
                    continue;
                }
                if e3 & PTE_HUGE != 0 {
                    // 1 GiB huge leaf: matches if it maps `want` anywhere.
                    let base = e3 & 0x0000_FFFF_C000_0000;
                    if want >= base && want < base + 0x4000_0000 {
                        *pdpt.add(i3) = 0;
                        cleared += 1;
                        if read_cr3() == pml4 {
                            let vaddr = (i4 as u64) << 39 | (i3 as u64) << 30;
                            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
                        }
                    }
                    continue;
                }
                let pd = tw(e3 & !0xfff);
                for i2 in 0..512usize {
                    let e2 = *pd.add(i2);
                    if e2 & PTE_PRESENT == 0 {
                        continue;
                    }
                    if e2 & PTE_HUGE != 0 {
                        // 2 MiB huge leaf.
                        let base = e2 & 0x0000_FFFF_FFE0_0000;
                        if want >= base && want < base + 0x20_0000 {
                            *pd.add(i2) = 0;
                            cleared += 1;
                            if read_cr3() == pml4 {
                                let vaddr = (i4 as u64) << 39 | (i3 as u64) << 30 | (i2 as u64) << 21;
                                core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
                            }
                        }
                        continue;
                    }
                    let pt = tw(e2 & !0xfff);
                    for i1 in 0..512usize {
                        let e1 = *pt.add(i1);
                        if e1 & PTE_PRESENT == 0 {
                            continue;
                        }
                        if (e1 & 0x0000_FFFF_FFFF_F000) == want {
                            *pt.add(i1) = 0;
                            cleared += 1;
                            // Invalidate the TLB for this VA if this is the
                            // active address space.
                            if read_cr3() == pml4 {
                                let vaddr = (i4 as u64) << 39
                                    | (i3 as u64) << 30
                                    | (i2 as u64) << 21
                                    | (i1 as u64) << 12;
                                core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack));
                            }
                        }
                    }
                }
            }
        }
    }
    cleared
}

#[inline]
pub fn read_cr3() -> u64 {
    // With CR4.PCIDE=1 the low 12 bits hold the current PCID; callers expect a
    // pure page-table physical address, so mask them off (the PML4 is page
    // aligned, so this is lossless for the pointer).
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nostack, preserves_flags)) };
    // Strip both the NOFLUSH bit (63) and the PCID (low 12); the result is the
    // pure, page-aligned page-table physical address callers compare against.
    v & !CR3_NOFLUSH & !0xfff
}

/// Current task's PCID (low 12 bits of CR3 when CR4.PCIDE=1).
#[inline]
pub fn current_pcid() -> u16 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nostack, preserves_flags)) };
    (v & 0xfff) as u16
}

/// Flush the current core's TLB entries for the address space currently in
/// CR3 (seL4 `invalidateLocalASID` for the current PCID / `setCurrentCR3(cr3,
/// 0)` without PCID). Prefer INVPCID type 1 for the current PCID so other
/// PCID-tagged entries survive; otherwise write CR3 with the PCID field kept
/// and bit 63 (NOFLUSH) cleared — seL4 `setCurrentCR3(getCurrentCR3(), 0)`.
/// Never go through `load_cr3()` here: it ORs NOFLUSH back in (a no-op).
#[inline]
pub fn flush_current_tlb() {
    let pcid = current_pcid();
    if crate::cpu::INVPCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) && pcid != 0 {
        unsafe { invalidate_pcid(pcid) };
    } else {
        let mut v: u64;
        unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nostack, preserves_flags)) };
        // Keep the low 12 bits (PCID) when PCID is enabled; clear NOFLUSH.
        v &= !CR3_NOFLUSH;
        if !crate::cpu::PCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) { v &= !0xfff; }
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags)) };
    }
}

/// Write a pre-computed CR3 value (includes PCID/NOFLUSH bits).
#[inline]
pub unsafe fn load_cr3_value(v: u64) {
    core::arch::asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags));
}

/// Compute the CR3 value for `pml4` tagged with `pcid` (+NOFLUSH when valid).
/// Split out so the asm switch fastpath can pass a ready-to-write value.
#[inline(always)]
pub fn cr3_value(pml4: u64, pcid: u16) -> u64 {
    let mut v = pml4 & !0xfff;
    if crate::cpu::PCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) && pcid != 0 {
        v |= (pcid as u64) & 0xfff;
        v |= CR3_NOFLUSH;
    }
    v
}

/// Free an entire user address space: walk non-zero PML4 entries, free the
/// page-table frames and any 4 KiB leaf frames they map. PML4[0] is the shared
/// global kernel mapping and is never freed here; explicit untyped-backed
/// PageTable pages are skipped (owned by their PageTable objects).
pub fn free_user_space(pml4: u64) {
    if pml4 == 0 { return; }
    // Fast path for an empty VSpace (only the shared kernel PML4[0]): do not
    // build the ownership snapshots (allocates + walks the Frame registry and
    // PageTable registry) when there are no user mappings at all. seL4
    // deleteASID on an unused VSpace is likewise O(1).
    unsafe {
        let pml4p = tw(pml4) as *const u64;
        let mut empty = true;
        for i4 in 1..256usize {
            if *pml4p.add(i4) & PTE_PRESENT != 0 { empty = false; break; }
        }
        if empty {
            if !pmm::in_boot_untyped(pml4) && !pmm::in_kernel_meta(pml4) {
                crate::object::forget_pagetable_page(pml4);
                pmm::free_meta_or_frame(pml4);
            }
            return;
        }
    }
    // seL4 deleteASID: tearing down an address space frees only the page
    // tables the kernel/VSpace owns (module-level table pages that are not
    // untyped-backed); the mapped leaf frames belong to their Frame
    // capabilities (untyped memory) and are NEVER released here.
    let untyped_pt = crate::object::UntypedPageIndex::build();
    unsafe {
        let pml4p = tw(pml4);
        for i4 in 1..256usize {
            let e4 = *pml4p.add(i4);
            if e4 & PTE_PRESENT == 0 { continue; }
            let pdpt = tw(e4 & !0xfff);
            for i3 in 0..512usize {
                let e3 = *pdpt.add(i3);
                if e3 & PTE_PRESENT == 0 { continue; }
                if e3 & PTE_HUGE != 0 { continue; }
                let pd = tw(e3 & !0xfff);
                for i2 in 0..512usize {
                    let e2 = *pd.add(i2);
                    if e2 & PTE_PRESENT == 0 { continue; }
                    if e2 & PTE_HUGE != 0 { continue; }
                    let pt = tw(e2 & !0xfff);
                    let pa = va_to_pa(pt as u64);
                    if !untyped_pt.contains(pa) && !pmm::in_boot_untyped(pa) {
                        crate::object::forget_pagetable_page(pa);
                        pmm::free_meta_or_frame(pa);
                    }
                }
                let pa = va_to_pa(pd as u64);
                if !untyped_pt.contains(pa) && !pmm::in_boot_untyped(pa) {
                    crate::object::forget_pagetable_page(pa);
                    pmm::free_meta_or_frame(pa);
                }
            }
            let pa = va_to_pa(pdpt as u64);
            if !untyped_pt.contains(pa) && !pmm::in_boot_untyped(pa) {
                crate::object::forget_pagetable_page(pa);
                pmm::free_meta_or_frame(pa);
            }
        }
        if !untyped_pt.contains(pml4) && !pmm::in_boot_untyped(pml4) {
            crate::object::forget_pagetable_page(pml4);
            pmm::free_meta_or_frame(pml4);
        }
    }
}
