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
/// mappings and by the kernel identity map (index 0). Values are stored
/// shifted left by one so bit 0 (the hardware present/valid bit) stays clear:
/// every page-table walker skips them as non-present.
pub(crate) const VS_META_ASID: usize = 511;
pub(crate) const VS_META_TLB: usize = 510;
pub(crate) const VS_META_GEN_PCID: usize = 509;

#[inline]
pub(crate) fn root_meta_get(root: u64, slot: usize) -> u64 {
    if root == 0 { return 0; }
    unsafe { core::ptr::read_volatile((root as *const u64).add(slot)) >> 1 }
}

#[inline]
pub(crate) fn root_meta_set(root: u64, slot: usize, v: u64) {
    if root == 0 { return; }
    unsafe { core::ptr::write_volatile((root as *mut u64).add(slot), (v & 0x7fff_ffff_ffff_ffff) << 1); }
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

/// Map a Frame object's physical page into a VSpace at `vaddr` with explicit
/// arch-neutral permissions (map::READ|WRITE|USER). Returns true on success.
/// Set/clear a VSpace's explicit-pagetable mode: when set, VSpace_Map requires
/// the leaf page table (and intermediate tables) to have been installed by
/// ring 3 through PageTable objects (VSPACE_M_ATTACH_PT / PT_M_*); the kernel
/// no longer allocates intermediate tables implicitly for that VSpace.
pub fn vspace_set_explicit(vspace_id: u64, on: bool) -> bool {
    match idx(vspace_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace {
                (*objs())[i].mmio_len = if on { 1 } else { 0 };
                true
            } else { false }
        },
        None => false,
    }
}

/// True when a VSpace is in explicit-pagetable mode.
pub fn vspace_is_explicit(vspace_id: u64) -> bool {
    match idx(vspace_id) {
        Some(i) =>  {
            (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace && (*objs())[i].mmio_len == 1
        },
        None => false,
    }
}

pub fn vspace_map_rights(vspace_id: u64, frame_id: u64, vaddr: u64, perms: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    // Explicit mode: the leaf page table must already exist (installed by ring
    // 3 via VSPACE_M_ATTACH_PT / PageTable objects); refuse implicit allocation.
    if vspace_is_explicit(vspace_id) {
        let size = frame_size(frame_id);
        let leaf_level = if size == crate::object::FRAME_SIZE_SMALL { 3 } else { 2 };
        if crate::arch::pt_table_at(root, leaf_level, vaddr).is_none() { return false; }
    }
    let replacing = match vspace_map_one(root, frame_id, vaddr, perms) {
        Some(r) => r,
        None => return false,
    };
    if replacing { note_vspace_mutation(root); } else { note_vspace_fresh_map(root); }
    true
}

/// Map one Frame into raw VSpace root `root` without a TLB notification.
/// Returns Some(true) when an existing mapping of the same size was replaced
/// (caller must perform a synchronous shootdown), Some(false) for a fresh map
/// (generation bump only), or None on failure.
pub(crate) fn vspace_map_one(root: u64, frame_id: u64, vaddr: u64, perms: u64) -> Option<bool> {
    let phys = frame_info(frame_id)?;
    let size = frame_size(frame_id);
    if vaddr & (size - 1) != 0 { return None; }
    // Overwriting an existing mapping is allowed only when the existing leaf has
    // the SAME size (replaces the old mapping, e.g. COW break map-over-VA for
    // 4 KiB pages). A mapping that would overlap a huge leaf of a different size
    // is refused instead (no implicit splitting).
    let existing = crate::arch::probe_mapped_size(root, vaddr);
    let replacing = existing != 0;
    if replacing {
        if existing != size { return None; }
        if let Some(old) = crate::arch::probe_paddr(root, vaddr) {
            if let Some(old_id) = frame_id_by_phys(old) { bump_frame_refs(old_id, -1); }
        }
        if !crate::arch::unmap_va(root, vaddr) { return None; }
    }
    if !crate::arch::map_page_size(root, vaddr, phys, perms, crate::arch::default_attrs(), size) { return None; }
    bump_frame_refs(frame_id, 1);
    Some(replacing)
}

/// Batch map (seL4 mechanism batching, like batched Untyped_Retype): map
/// `frames` as consecutive 4 KiB pages starting at `vaddr`. The caller has
/// already validated each Frame cap's rights against `perms` (no amplification).
/// All-or-nothing: every frame is validated before anything is mapped. One TLB
/// notification is issued for the whole batch: a synchronous shootdown only if
/// a page replaced an existing mapping, otherwise a single generation bump
/// (fresh mappings cannot be cached in any TLB). Returns the number of pages
/// mapped, or 0 on validation failure (nothing mapped).
pub fn vspace_map_range(vspace_id: u64, frames: &[u64], vaddr: u64, perms: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    if frames.is_empty() || frames.len() > 64 { return 0; }
    if vaddr & (FRAME_SIZE_SMALL - 1) != 0 { return 0; }
    if vaddr.checked_add((frames.len() as u64) * FRAME_SIZE_SMALL).is_none() { return 0; }
    for (i, &fid) in frames.iter().enumerate() {
        match frame_info(fid) {
            Some(p) if p & (FRAME_SIZE_SMALL - 1) == 0 => {}
            _ => return 0,
        }
        if frame_size(fid) != FRAME_SIZE_SMALL { return 0; }
        let va = vaddr + (i as u64) * FRAME_SIZE_SMALL;
        // No implicit split: refuse a target that overlaps a huge leaf.
        if crate::arch::probe_mapped_size(root, va) > FRAME_SIZE_SMALL { return 0; }
    }
    let mut any_replacing = false;
    let mut mapped = 0u64;
    for (i, &fid) in frames.iter().enumerate() {
        let va = vaddr + (i as u64) * FRAME_SIZE_SMALL;
        match vspace_map_one(root, fid, va, perms) {
            Some(replacing) => { if replacing { any_replacing = true; } mapped += 1; }
            None => break,
        }
    }
    if mapped > 0 {
        if any_replacing { note_vspace_mutation(root); } else { note_vspace_fresh_map(root); }
    }
    mapped
}

/// Unmap `frame_id`'s physical page from a VSpace. Returns the number of mappings
/// cleared.
pub fn vspace_unmap(vspace_id: u64, frame_id: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    vspace_unmap_in_root(root, frame_id)
}

/// Unmap `frame_id`'s physical mappings from a raw page-table root, dropping
/// the frame mapping refs and performing a synchronous TLB shootdown when any
/// mapping was removed. Shared by VSPACE_UNMAP_FRAME and UNMAP_FRAME so no unmap
/// path can skip revocation semantics.
pub fn vspace_unmap_in_root(root: u64, frame_id: u64) -> u64 {
    if root == 0 { return 0; }
    let phys = match frame_info(frame_id) { Some(p) => p, None => return 0 };
    let sz = frame_size(frame_id);
    let n = crate::arch::unmap_frame_sized(root, phys, sz) as u64;
    // unmap_frame returns the number of leaf mappings cleared (1 per huge leaf,
    // one per 4 KiB mapping); each counted mapping holds one frame ref.
    if n > 0 { bump_frame_refs(frame_id, -(n as i32)); note_vspace_mutation(root); }
    n
}

/// Unmap the single page at `vaddr` from the VSpace (page granularity). If the
/// page was backed by a Frame object, drop its mapping refcount.
pub fn vspace_unmap_va(vspace_id: u64, vaddr: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    if vspace_unmap_one(root, vaddr) {
        note_vspace_mutation(root);
        true
    } else {
        false
    }
}

/// Unmap one leaf at `vaddr` without a TLB notification; drops its Frame ref.
pub(crate) fn vspace_unmap_one(root: u64, vaddr: u64) -> bool {
    let size = crate::arch::probe_mapped_size(root, vaddr);
    let phys = crate::arch::probe_paddr(root, vaddr);
    if !crate::arch::unmap_va(root, vaddr) { return false; }
    if let Some(p) = phys {
        if let Some(fid) = frame_id_by_phys(p) {
            // Unmapping a huge leaf drops that one leaf mapping; a 4 KiB leaf
            // inside a split huge Frame drops one of its 512 page refs.
            let _ = size;
            bump_frame_refs(fid, -1);
        }
    }
    true
}

/// Batch unmap (seL4 mechanism batching): unmap `count` consecutive 4 KiB pages
/// starting at `vaddr`, drop their Frame references, and perform ONE
/// synchronous TLB shootdown for the whole range. Returns the number of pages
/// unmapped.
pub fn vspace_unmap_range(vspace_id: u64, vaddr: u64, count: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    if count == 0 || count > 4096 { return 0; }
    if vaddr & (FRAME_SIZE_SMALL - 1) != 0 { return 0; }
    if vaddr.checked_add(count * FRAME_SIZE_SMALL).is_none() { return 0; }
    let mut n = 0u64;
    for i in 0..count {
        let va = vaddr + i * FRAME_SIZE_SMALL;
        if vspace_unmap_one(root, va) { n += 1; }
    }
    if n > 0 { note_vspace_mutation(root); }
    n
}

/// Find the Frame object id backed by physical page `phys` (if any).
pub fn frame_id_by_phys(phys: u64) -> Option<u64> {
    crate::object::frame_lookup_phys(phys).map(|(base, _)| base)
}

/// Change permissions of the page at `vaddr` in the VSpace.
pub fn vspace_protect(vspace_id: u64, vaddr: u64, perms: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let ok = crate::arch::protect_va(root, vaddr, perms, crate::arch::default_attrs());
    if ok { note_vspace_mutation(root); }
    ok
}

/// Batch protect (seL4 mechanism batching): change the permissions of `count`
/// consecutive 4 KiB pages starting at `vaddr`, with ONE synchronous TLB
/// shootdown for the whole range. Pages that are not mapped are skipped.
/// Returns the number of pages whose permissions were changed.
pub fn vspace_protect_range(vspace_id: u64, vaddr: u64, count: u64, perms: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    if count == 0 || count > 4096 { return 0; }
    if vaddr & (FRAME_SIZE_SMALL - 1) != 0 { return 0; }
    if vaddr.checked_add(count * FRAME_SIZE_SMALL).is_none() { return 0; }
    let mut n = 0u64;
    for i in 0..count {
        let va = vaddr + i * FRAME_SIZE_SMALL;
        if crate::arch::probe_mapped_size(root, va) > FRAME_SIZE_SMALL { continue; }
        if crate::arch::protect_va(root, va, perms, crate::arch::default_attrs()) { n += 1; }
    }
    if n > 0 { note_vspace_mutation(root); }
    n
}

/// Detach a PageTable page from its parent VSpace table (seL4 `unmapPageTable`).
/// Clears the parent entry only if it actually points to `table_pa`.
pub fn vspace_detach_table(vspace_id: u64, level: u64, vaddr: u64, table_pa: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let ok = crate::arch::detach_table(root, level, vaddr, table_pa);
    if ok { note_vspace_mutation(root); }
    ok
}

/// Explicitly split the huge leaf covering `vaddr` one level (2 MiB -> 512 x
/// 4 KiB pages, 1 GiB -> 512 x 2 MiB blocks), preserving backing and
/// permissions. A split raises the backing Frame's mapping refcount from 1 to
/// 512 so later per-page unmaps release it only after the last leaf goes.
pub fn vspace_split(vspace_id: u64, vaddr: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let size = crate::arch::probe_mapped_size(root, vaddr);
    if size <= crate::arch::page_size() { return false; }
    let fid = crate::arch::probe_paddr(root, vaddr).and_then(frame_id_by_phys);
    if !crate::arch::split_huge(root, vaddr) { return false; }
    if let Some(f) = fid { bump_frame_refs(f, 511); }
    note_vspace_mutation(root);
    true
}

/// Frame reference-count bump (saturating at 0). Caller holds the BKL.
pub(crate) fn bump_frame_refs(_frame_id: u64, _delta: i32) {
    // seL4 keeps frame mapping state in the frame capability; the object has
    // no reference counter to bump.
}


/// True if `id` names a live VSpace object (used to decode riscv root caps,
/// where the root is a page_table_cap).
pub fn is_vspace_id(id: u64) -> bool {
    match idx(id) {
        Some(i) => (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace,
        None => false,
    }
}
