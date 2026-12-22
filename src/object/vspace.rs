//! Object subsystem: vspace.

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

/// Protects VSPACE_GENS: map/unmap/protect and context switches on several cores
/// touch it concurrently, and the Vec may reallocate. Held only for the short
/// table lookup/update — never across a shootdown or any lock the shootdown
/// path acquires.
pub(crate) static VSPACE_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

pub(crate) fn vspace_gens() -> &'static mut alloc::vec::Vec<VSpaceInfo> {
    unsafe {
        if (*core::ptr::addr_of!(VSPACE_GENS)).is_none() { VSPACE_GENS = Some(alloc::vec::Vec::new()); }
        (*core::ptr::addr_of_mut!(VSPACE_GENS)).as_mut().unwrap()
    }
}

pub fn vspace_tlb_gen(root: u64) -> u32 {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter() { if e.root == root { return e.gen; } }
    0
}

/// The canonical PCID for a VSpace root (allocated lazily, monotonic, never
/// reused). 0 means "no PCID" (CPU lacks PCID or pool exhausted).
pub fn vspace_pcid(root: u64) -> u16 {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter() { if e.root == root { return e.pcid; } }
    let p = crate::sched::alloc_pcid();
    v.push(VSpaceInfo { root, gen: 0, pcid: p, tlbbitmap: 0 });
    p
}

/// A VSpace object was destroyed: drop its gen/PCID record (the PCID is never
/// reissued, so stale TLB entries under it remain unreachable).
pub fn forget_vspace(root: u64) {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    if let Some(pos) = v.iter().position(|e| e.root == root) { v.remove(pos); }
}

pub fn bump_vspace_tlb(root: u64) {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter_mut() {
        if e.root == root { e.gen = e.gen.wrapping_add(1); return; }
    }
    v.push(VSpaceInfo { root, gen: 1, pcid: 0, tlbbitmap: 0 });
}

/// Record that core `core` now has VSpace `root` loaded (context switch in).
/// Also returns the VSpace's PCID (one lock acquisition for both).
pub fn vspace_switch_in(root: u64, core: usize) -> u16 {
    if root == 0 { return 0; }
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    let bit = 1u64 << (core & 63);
    for e in v.iter_mut() {
        if e.root == root {
            e.tlbbitmap |= bit;
            return e.pcid;
        }
    }
    let p = crate::sched::alloc_pcid();
    v.push(VSpaceInfo { root, gen: 0, pcid: p, tlbbitmap: bit });
    p
}

/// Record that core `core` no longer has VSpace `root` loaded (context switch out).
pub fn vspace_switch_out(root: u64, core: usize) {
    if root == 0 { return; }
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    let bit = 1u64 << (core & 63);
    for e in v.iter_mut() {
        if e.root == root { e.tlbbitmap &= !bit; return; }
    }
}

/// Current TLB-bitmap mask for VSpace `root` (cores with it loaded).
pub fn vspace_tlbbitmap(root: u64) -> u64 {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter() { if e.root == root { return e.tlbbitmap; } }
    0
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
                Some((*objs())[i].mmio_base)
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
    if !crate::arch::map_page_size(root, vaddr, phys, perms, size) { return None; }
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

/// Map a Frame object's physical page into a VSpace at `vaddr` (read/write/user).
/// Returns true on success.
pub fn vspace_map(vspace_id: u64, frame_id: u64, vaddr: u64) -> bool {
    vspace_map_rights(vspace_id, frame_id, vaddr,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER)
}

/// Map a Frame object (any size) into a raw VSpace root at `vaddr` with RW+USER
/// and bump its mapping refcount. Used by FRAME_MAP (caller's own space).
pub fn vspace_map_frame_into_root(root: u64, frame_id: u64, vaddr: u64, size: u64) -> bool {
    vspace_map_frame_into_root_rights(root, frame_id, vaddr, size,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER)
}

/// Like vspace_map_frame_into_root but with explicit mapping permissions
/// (FRAME_MAP must not amplify the Frame cap's rights: a read-only Frame cap
/// maps read-only, not writable).
pub fn vspace_map_frame_into_root_rights(root: u64, frame_id: u64, vaddr: u64, size: u64, perms: u64) -> bool {
    let phys = match frame_info(frame_id) { Some(p) => p, None => return false };
    let perms = perms | crate::arch::map::USER;
    // Refuse cross-size overlap (no implicit split), and never overwrite a
    // mapping of a DIFFERENT frame: FRAME_MAP requires a free or same-frame VA
    // (map_frame_into picks one). Silently replacing another frame's PTE would
    // alias that frame's VA to this one and drop its mapping ref.
    let existing = crate::arch::probe_mapped_size(root, vaddr);
    if existing != 0 {
        if existing != size { return false; }
        let same = crate::arch::probe_paddr(root, vaddr)
            .map(|p| p & !0xfff) == Some(phys & !0xfff);
        if !same { return false; }
        // Idempotent re-map of the same Frame: keep the existing mapping/ref.
        return true;
    }
    if !crate::arch::map_page_size(root, vaddr, phys, perms, size) { return false; }
    bump_frame_refs(frame_id, 1);
    note_vspace_fresh_map(root);
    true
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
pub(crate) fn frame_id_by_phys(phys: u64) -> Option<u64> {
    let f = phys & !0xfff;
     {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Frame && e.frame != 0 {
                let sz = if e.frame_size == 0 { FRAME_SIZE_SMALL } else { e.frame_size };
                if f >= e.frame && f < e.frame + sz {
                    return Some(OBJ_ID_BASE + (i as u64) + 1);
                }
            }
        }
    }
    None
}

/// Change permissions of the page at `vaddr` in the VSpace.
pub fn vspace_protect(vspace_id: u64, vaddr: u64, perms: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let ok = crate::arch::protect_va(root, vaddr, perms);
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
        if crate::arch::protect_va(root, va, perms) { n += 1; }
    }
    if n > 0 { note_vspace_mutation(root); }
    n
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

pub(crate) fn deferred_free() -> &'static mut alloc::vec::Vec<(u64, u64)> {
    unsafe {
        if (*core::ptr::addr_of!(DEFERRED_FREE)).is_none() { DEFERRED_FREE = Some(alloc::vec::Vec::new()); }
        (*core::ptr::addr_of_mut!(DEFERRED_FREE)).as_mut().unwrap()
    }
}

pub(crate) fn defer_free_frame(phys: u64, size: u64) {
    let f = phys & !0xfff;
    let v = deferred_free();
    if !v.iter().any(|&(p, _)| p == f) { v.push((f, size)); }
}

pub(crate) fn is_deferred_free(phys: u64) -> bool {
    let f = phys & !0xfff;
    deferred_free().iter().any(|&(p, _)| p == f)
}

pub(crate) fn drop_deferred_free(phys: u64) -> u64 {
    let f = phys & !0xfff;
    let v = deferred_free();
    if let Some(pos) = v.iter().position(|&(p, _)| p == f) {
        let (_, sz) = v.remove(pos);
        sz
    } else { 0 }
}

/// Count live Frame objects backed by physical page `phys`.
pub(crate) fn frame_refs_of(phys: u64) -> u32 {
    let f = phys & !0xfff;
    let mut n = 0u32;
     {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Frame && e.frame != 0 && (e.frame & !0xfff) == f {
                n = n.saturating_add(e.frame_refs);
            }
        }
    }
    n
}

/// Frame reference-count bump (saturating at 0). Caller holds the BKL.
pub(crate) fn bump_frame_refs(frame_id: u64, delta: i32) {
    let mut phys = 0u64;
    let mut became_zero = false;
    if let Some(i) = idx(frame_id) {
         {
            if (*objs())[i].live {
                let cur = (*objs())[i].frame_refs as i32;
                let next = (cur + delta).max(0) as u32;
                (*objs())[i].frame_refs = next;
                if next == 0 && delta < 0 { became_zero = true; phys = (*objs())[i].frame; }
            }
        }
    }
    if became_zero && phys != 0 && is_deferred_free(phys) {
        // Last mapping of a destroyed-but-mapped Frame is gone: free it now.
        let sz = drop_deferred_free(phys);
        let pages = core::cmp::max(1, (sz as usize) / pmm::FRAME_SIZE);
        // A huge frame may still be mapped in other spaces via unmap_frame-based
        // paths; unmap the whole range first, then free every 4 KiB page.
        for p in 0..pages {
            let f = phys + (p * pmm::FRAME_SIZE) as u64;
            crate::sched::unmap_frame_everywhere(f);
        }
        for p in 0..pages {
            pmm::free_frame(phys + (p * pmm::FRAME_SIZE) as u64);
        }
    }
}

/// Account one live mapping of a Frame object (used by TCB.MAP_INTO / FRAME_MAP).
pub fn frame_map_ref(frame_id: u64) { bump_frame_refs(frame_id, 1); }

/// Drop one live mapping reference of a Frame object.
pub fn frame_unmap_ref(frame_id: u64) { bump_frame_refs(frame_id, -1); }

/// Reference count of a Frame object.
pub fn frame_refs(frame_id: u64) -> u32 {
    match idx(frame_id) {
        Some(i) =>  {
            if (*objs())[i].live { (*objs())[i].frame_refs } else { 0 }
        },
        None => 0,
    }
}
