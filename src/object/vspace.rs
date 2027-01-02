//! Object subsystem: vspace.
#![allow(dead_code)]

use super::*;
use crate::pmm;

/// Per-root TLB generation + canonical PCID (ASID). A VSpace's PCID belongs to
/// the VSpace, not to a task (seL4: ASID is a property of the address space), so
/// every task sharing the same page-table root uses the same PCID. The
/// generation is bumped on EVERY map/unmap/protect (seL4-style: an address-space
/// modification always invalidates the TLB view of every core running it), and
/// `arch` flushes active mappings + sends a shootdown IPI to cores running the
/// space.
/// Per-VSpace record: (root, tlb_gen, pcid, tlbbitmap). `tlbbitmap` is seL4's
/// x86 TLB bitmap: a mask of the cores that currently have this VSpace loaded
/// (maintained on every context switch). A shootdown reads the mask directly
/// instead of scanning other cores' current task, eliminating the race where a
/// core switches into the VSpace between the scan and the IPI.

/// Protects the per-VSpace TLB state in the object entries: map/unmap/protect
/// and context switches on several cores touch it concurrently.
pub(crate) static VSPACE_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

/// Per-VSpace kernel metadata lives in the VSpace root page's reserved upper
/// entries (seL4's `tlb_bitmap_init`/`tlb_bitmap_set` store TLB state in the
/// root page's reserved top entries). User VAs stop at `user_top()` (index
/// <= 255 on all three architectures), so entries 508..511 are unused by user
/// mappings and by the kernel window (index 510 = TLBBITMAP_PPTR metadata, 511 = PPTR_BASE). Values are stored
/// shifted left by one so bit 0 (the hardware present/valid bit) stays clear:
/// every page-table walker skips them as non-present.
pub(crate) const VS_META_ASID: usize = 508;
pub(crate) const VS_META_GEN_PCID: usize = 509;
pub(crate) const VS_META_TLB: usize = 510;

#[inline]
pub(crate) fn root_meta_get(root: u64, slot: usize) -> u64 {
    if root == 0 { return 0; }
    #[cfg(target_arch = "riscv64")]
    {
        // Sv39 has no spare L2 entry for per-root metadata: entries 256..511
        // are the kernel half (direct map / image / KDEV). Store the ASID in
        // the VSpace object's Entry (mmio_len); PCID/TLB generation are unused.
        if slot == VS_META_ASID {
            if let Some(i) = vspace_entry(root) { return (*objs())[i].mmio_len; }
        }
        return 0;
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        unsafe { core::ptr::read_volatile((root as *const u64).add(slot)) >> 1 }
    }
}

#[inline]
pub(crate) fn root_meta_set(root: u64, slot: usize, v: u64) {
    if root == 0 { return; }
    #[cfg(target_arch = "riscv64")]
    {
        if slot == VS_META_ASID {
            if let Some(i) = vspace_entry(root) { (*objs())[i].mmio_len = v; }
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        unsafe { core::ptr::write_volatile((root as *mut u64).add(slot), (v & 0x7fff_ffff_ffff_ffff) << 1); }
    }
}

/// Find the live VSpace object whose root page is `root` (slow path only:
/// mapping/teardown; the context-switch fastpath uses the root-page metadata).
fn vspace_entry(root: u64) -> Option<usize> {
    if root == 0 { return None; }
    for i in crate::object::live_entry_addrs() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::VSpace && e.frame == root { return Some(i); }
    }
    None
}

/// Ensure the root page carries a canonical PCID (allocated lazily, monotonic,
/// never reused) and return (pcid, tlb_gen). seL4 keeps both in the VSpace
/// root (ASID + TLB bitmap); here they live in the root's reserved entries.
#[inline(always)]
pub fn vspace_pcid_gen(root: u64) -> (u16, u32) {
    if root == 0 { return (0, 0); }
    let v = root_meta_get(root, VS_META_GEN_PCID);
    let p = v as u16;
    if p != 0 { return (p, (v >> 32) as u32); }
    let _l = VSPACE_LOCK.lock();
    let v = root_meta_get(root, VS_META_GEN_PCID);
    let p = v as u16;
    if p != 0 { return (p, (v >> 32) as u32); }
    let p = crate::sched::alloc_pcid();
    root_meta_set(root, VS_META_GEN_PCID, (v & 0xffff_ffff_0000) | p as u64);
    (p, (v >> 32) as u32)
}

pub fn vspace_tlb_gen(root: u64) -> u32 {
    if root == 0 { return 0; }
    (root_meta_get(root, VS_META_GEN_PCID) >> 32) as u32
}

/// The canonical PCID for a VSpace root (allocated lazily, monotonic, never
/// reused). 0 means "no PCID" (CPU lacks PCID or pool exhausted).
#[inline]
pub fn vspace_pcid(root: u64) -> u16 { vspace_pcid_gen(root).0 }

/// A VSpace object was destroyed: its entry is freed (PCID is never reissued,
/// so stale TLB entries under it remain unreachable).
pub fn forget_vspace(_root: u64) {}

pub fn bump_vspace_tlb(root: u64) {
    if root == 0 { return; }
    let _l = VSPACE_LOCK.lock();
    let v = root_meta_get(root, VS_META_GEN_PCID);
    let gen = (v >> 32) as u32;
    root_meta_set(root, VS_META_GEN_PCID, ((gen.wrapping_add(1) as u64) << 32) | (v & 0xffff_ffff));
}

/// seL4 `tlb_bitmap_set`: mark this core as having the VSpace loaded. The
/// bitmap lives in the root page's reserved metadata (no lock, no object-table
/// scan). seL4's x86 implementation is a plain, non-atomic OR of the core's
/// bit: each core writes its own bit and the bitmap is only used as a
/// shootdown hint (switch-out never clears it; `invalidateLocalASID` clears a
/// core's bit when the ASID is flushed on that core). Encoding: value stored
/// shifted left by 1.
#[inline]
pub fn vspace_tlb_bitmap_set(root: u64, core: usize) {
    if root == 0 { return; }
    #[cfg(target_arch = "riscv64")] { let _ = (root, core); return; }
    let bit = 1u64 << ((core & 63) + 1);
    unsafe {
        // seL4's x86 tlb_bitmap_set is a plain OR under the single big kernel
        // lock. easyos runs the fastpath under a per-core lock, so two cores
        // can switch into the same VSpace concurrently: the OR must be atomic.
        // Once the bit is already set (the common case after the first switch
        // into this VSpace: the bit is only cleared by a shootdown while this
        // core is not running it) a plain load skips the locked OR.
        let p = (root as *const core::sync::atomic::AtomicU64).add(VS_META_TLB);
        if (*p).load(core::sync::atomic::Ordering::Relaxed) & bit == 0 {
            (*p).fetch_or(bit, core::sync::atomic::Ordering::Release);
        }
    }
}

/// seL4 `tlb_bitmap_unset`: clear this core's bit (`invalidateLocalASID` when
/// the VSpace is not current on this core; also used to drop stale bits).
/// Off the context-switch hot path.
#[inline]
pub fn vspace_tlb_bitmap_clear(root: u64, core: usize) {
    if root == 0 { return; }
    #[cfg(target_arch = "riscv64")] { let _ = (root, core); return; }
    let bit = 1u64 << ((core & 63) + 1);
    unsafe {
        let p = (root as *const core::sync::atomic::AtomicU64).add(VS_META_TLB);
        (*p).fetch_and(!bit, core::sync::atomic::Ordering::Release);
    }
}

/// Record that core `core` now has VSpace `root` loaded (context switch in).
/// Also returns the VSpace's PCID.
pub fn vspace_switch_in(root: u64, core: usize) -> u16 {
    if root == 0 { return 0; }
    vspace_tlb_bitmap_set(root, core);
    vspace_pcid(root)
}

/// Record that core `core` no longer has VSpace `root` loaded (context switch out).
pub fn vspace_switch_out(root: u64, core: usize) {
    if root == 0 { return; }
    vspace_tlb_bitmap_clear(root, core);
}

/// Current TLB-bitmap mask for VSpace `root` (cores with it loaded).
pub fn vspace_tlbbitmap(root: u64) -> u64 {
    if root == 0 { return 0; }
    let _l = VSPACE_LOCK.lock();
    root_meta_get(root, VS_META_TLB)
}

#[inline]
pub(crate) fn note_vspace_mutation(root: u64) {
    // Revocation/permission change or replacement of an existing mapping: MUST
    // be globally effective before the syscall returns (seL4: unmapping/protect
    // is synchronous across cores). Bump the generation, then flush locally and
    // wait for every core currently running this VSpace to acknowledge.
    bump_vspace_tlb(root);
    crate::sched::shootdown_vspace_sync(root, vspace_pcid(root));
}

#[inline]
pub(crate) fn note_vspace_fresh_map(root: u64) {
    // A mapping installed into a previously non-present slot is NOT visible in
    // any core's TLB (translations are only cached for present mappings). No
    // remote invalidation is required: just bump the generation so a core that
    // later switches into this VSpace refreshes its TLB. This removes the
    // per-page IPI storm when a supervisor materialises guest pages while the
    // guest runs on another core (issue #23).
    bump_vspace_tlb(root);
}

pub fn vspace_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace {
                Some((*objs())[i].frame)
            } else { None }
        },
        None => None,
    }
}

// NOTE (seL4 semantics): there is no `VSpace_Map`-by-frame-id kernel API and
// no global Frame registry. seL4 maps via `Page_Map` on the Frame capability
// (decodeX86FrameInvocation reads capFBasePtr/capFSize from the cap), and
// deletes an address space with `deleteASID` (flush/ASID release only — the
// VSpace does not own the mapped frames). The old frame-id based helpers here
// (vspace_map_rights / vspace_map_one / vspace_map_range / vspace_unmap* /
// vspace_protect* / vspace_split / frame_id_by_phys / bump_frame_refs) were
// internal shortcuts over the removed frame table and are deleted.

/// Detach a PageTable page from its parent VSpace table (seL4 `unmapPageTable`).
/// Clears the parent entry only if it actually points to `table_pa`.
pub fn vspace_detach_table(vspace_id: u64, level: u64, vaddr: u64, table_pa: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let ok = crate::arch::detach_table(root, level, vaddr, table_pa);
    if ok { note_vspace_mutation(root); }
    ok
}

/// True if `id` names a live VSpace object (used to decode riscv root caps,
/// where the root is a page_table_cap).
pub fn is_vspace_id(id: u64) -> bool {
    match idx(id) {
        Some(i) => (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace,
        None => false,
    }
}
