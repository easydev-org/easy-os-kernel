//! Object subsystem: untyped.

use super::*;
use crate::pmm;

/// Create an untyped memory region of `pages` frames (seL4-style); returns its id.
/// The holder can carve frames out of it with `untyped_retype_frame`.
/// Upper bound (in pages) for a single allocation: it can never exceed the whole
/// managed physical RAM. This replaces the old hard-coded 262144-page (1 GiB) cap,
/// so with the dynamic PMM a single untyped/region may now span all of RAM.
#[inline]
pub(crate) fn max_alloc_pages() -> usize {
    (pmm::ram_top() / pmm::FRAME_SIZE as u64) as usize
}

/// Create the boot untyped over the physical range `[base, base + bytes)` which
/// the caller has ALREADY claimed from the PMM (pmm::take_run). The kernel's
/// own PMM pool is the complement of this range. Returns the object id.
pub fn create_boot_untyped(base: u64, bytes: u64) -> Option<u64> {
    crate::pmm::set_boot_untyped_range(base, bytes);
    if base == 0 || bytes == 0 || bytes % pmm::FRAME_SIZE as u64 != 0 { return None; }
    let pages = (bytes / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64];
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Untyped,
                    frame: base,
                    mmio_base: 0,
                    mmio_len: bytes,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                let id = OBJ_ID_BASE + (i as u64) + 1;
                BOOT_UNTYPED_ID = id;
                return Some(id);
            }
        }
    }
    None
}

/// Object id of the boot untyped (0 before boot_init_untyped runs).
pub fn boot_untyped_id() -> u64 { unsafe { BOOT_UNTYPED_ID } }

/// (base, total bytes) of an untyped region, or None.
pub fn untyped_info(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped {
                Some(((*objs())[i].frame, (*objs())[i].mmio_len))
            } else {
                None
            }
        },
        None => None,
    }
}

/// Supported Frame object sizes (seL4-sized frames): 4 KiB, 2 MiB, 1 GiB.
pub const FRAME_SIZE_SMALL: u64 = 4096;

pub const FRAME_SIZE_LARGE: u64 = 0x20_0000;

pub const FRAME_SIZE_HUGE: u64 = 0x4000_0000;

/// Carve a single 4 KiB Frame out of the untyped region `untyped_id` at byte
/// `offset`.
pub fn untyped_retype_frame(untyped_id: u64, offset: u64) -> Option<u64> {
    untyped_retype_frame_sized(untyped_id, offset, FRAME_SIZE_SMALL)
}

/// Carve a Frame of `size` bytes (4096, 2 MiB, 1 GiB) out of the untyped region
/// `untyped_id` at byte `offset` (aligned to `size`, within the region). All
/// pages of the frame are marked as subdivided in the untyped bitmap; the
/// physical base must be aligned to `size` (the untyped base is page-aligned, so
/// we verify the resulting physical address alignment as well).
pub fn untyped_retype_frame_sized(untyped_id: u64, offset: u64, size: u64) -> Option<u64> {
    if size != FRAME_SIZE_SMALL && size != FRAME_SIZE_LARGE && size != FRAME_SIZE_HUGE {
        return None;
    }
    let (base, len) = untyped_info(untyped_id)?;
    if offset % size != 0 || offset + size > len {
        return None;
    }
    let phys = base + offset;
    if phys % size != 0 {
        return None; // hardware requires a leaf's PA aligned to its size
    }
    let uidx = idx(untyped_id)?;
    let first_page = (offset / pmm::FRAME_SIZE as u64) as usize;
    let npages = (size / pmm::FRAME_SIZE as u64) as usize;
    // Retype-on-demand: refuse to carve pages already subdivided (no overlap).
    unsafe {
        for p in 0..npages {
            let pg = first_page + p;
            if pg / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0 {
                return None;
            }
        }
        for p in 0..npages {
            let pg = first_page + p;
            (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
        }
        // seL4 retype clearing: zero the whole frame so no stale data from a
        // previous owner is readable by the new capability holder.
        core::ptr::write_bytes(phys as *mut u8, 0, size as usize);
    }
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Frame,
                    frame: phys,
                    mmio_base: 0,
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: size, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Size in bytes of a Frame object (4096 for non-Frame / unknown).
pub fn frame_size(id: u64) -> u64 {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame {
                let sz = (*objs())[i].frame_size;
                if sz == 0 { FRAME_SIZE_SMALL } else { sz }
            } else { FRAME_SIZE_SMALL }
        },
        None => FRAME_SIZE_SMALL,
    }
}

/// (physical base) of a Frame object, or None.
pub fn frame_info(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame {
                Some((*objs())[i].frame)
            } else {
                None
            }
        },
        None => None,
    }
}

/// Carve a contiguous SharedRegion of `pages` pages from untyped `untyped_id` at
/// byte `offset`. Returns the region object id. The region aliases the untyped's
/// physical memory (like a Frame); it doesn't own it.
pub fn untyped_retype_region(untyped_id: u64, offset: u64, pages: usize) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    let bytes = (pages * pmm::FRAME_SIZE) as u64;
    if pages == 0
        || offset % pmm::FRAME_SIZE as u64 != 0
        || offset + bytes > len
    {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let first = (offset / pmm::FRAME_SIZE as u64) as usize;
    // Reserve all `pages` pages; refuse if any is already subdivided.
     {
        for p in 0..pages {
            let pg = first + p;
            if pg / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0 {
                return None;
            }
        }
        for p in 0..pages {
            let pg = first + p;
            (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
        }
    }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, bytes as usize) };
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::SharedRegion,
                    frame: phys,
                    mmio_base: 0,
                    mmio_len: bytes,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: alloc_va_slot(), reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Initialise the boot untyped pool with `pages` pages (called once at boot).
pub fn init_boot_untyped(pages: usize) {
    if pages == 0 || pages > max_alloc_pages() {
        return;
    }
    if let Some(base) = pmm::alloc_contiguous(pages) {
        unsafe {
            BOOT_UNTYPED_BASE = base;
            BOOT_UNTYPED_OFF = 0;
            BOOT_UNTYPED_LEN = (pages * pmm::FRAME_SIZE) as u64;
        }
    }
}

/// Carve a contiguous region of `pages` pages from the boot untyped pool, if it
/// has room. Returns (phys_base, true) for a pool-carved region, or None if the
/// pool is exhausted/uninitialised (caller falls back to direct allocation).
pub(crate) fn carve_boot_untyped(pages: usize) -> Option<u64> {
    let need = (pages * pmm::FRAME_SIZE) as u64;
    unsafe {
        if BOOT_UNTYPED_BASE == 0 || BOOT_UNTYPED_OFF + need > BOOT_UNTYPED_LEN {
            return None;
        }
        let phys = BOOT_UNTYPED_BASE + BOOT_UNTYPED_OFF;
        BOOT_UNTYPED_OFF += need;
        Some(phys)
    }
}

/// Retype a page of the untyped as a first-class TCB object OR SchedContext. We
/// reserve one page's worth of the untyped bitmap (the object metadata itself
/// lives in the object table, like every kernel object; the untyped page is the
/// "backing store" seL4 consumes per TCB/SC).
pub(crate) fn retype_metadata_obj(untyped_id: u64, offset: u64, ty: ObjType) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 {
            return None;
        }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let phys = base + offset;
    // seL4: retype clears the object memory before handing it to the new owner,
    // so a page recycled from another security domain never leaks its old
    // contents (issue: untyped_retype previously left stale bytes readable).
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, pmm::FRAME_SIZE) };
    // A TCB object also owns its kernel stack, carved from the SAME untyped
    // right after the TCB page (seL4: the TCB's stack is part of the object's
    // untyped allocation). Reserve and zero the stack pages now.
    let mut kstack = 0u64;
    if ty == ObjType::Tcb {
        let kpages = (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
        let first = page + 1;
        if first + kpages > (*ubits())[uidx].len() * 64 {
            return None;
        }
         {
            for p in 0..kpages {
                let pg = first + p;
                if pg / 64 >= (*ubits())[uidx].len()
                    || ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0
                {
                    return None;
                }
                (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
            }
        }
        kstack = base + offset + pmm::FRAME_SIZE as u64;
        unsafe {
            core::ptr::write_bytes(kstack as *mut u8, 0, kpages * pmm::FRAME_SIZE);
        }
    }
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty,
                    frame: phys,
                    tcb_kstack: kstack,
                    mmio_base: 0,
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Retype an untyped page as a first-class TCB object (seL4 TCB).
pub fn untyped_retype_tcb(untyped_id: u64, offset: u64) -> Option<u64> {
    retype_metadata_obj(untyped_id, offset, ObjType::Tcb)
}

/// Retype an untyped page as a first-class SchedContext object (seL4 SchedContext).
pub fn untyped_retype_sched_context(untyped_id: u64, offset: u64) -> Option<u64> {
    retype_metadata_obj(untyped_id, offset, ObjType::SchedContext)
}

/// Retype a page of the untyped as a first-class VSpace object (seL4 VSpace): a
/// page-table root. The untyped page backs the object; the actual PML4 root is
/// allocated fresh (zero-filled) so the VSpace starts empty.
pub fn untyped_retype_vspace(untyped_id: u64, offset: u64) -> Option<u64> {
    // Reserve the untyped page (ownership accounting), then create the object.
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 {
            return None;
        }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    // A new, zeroed page-table root for this VSpace (identity low map so kernel is
    // reachable if it's ever loaded; user mappings go above 1 GiB).
    let root = crate::arch::new_kernel_space();
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::VSpace,
                    frame: base + offset, // the untyped page backing this object
                    mmio_base: root,      // the PML4 root physical address
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Retype a 4 KiB page of the untyped as a first-class Endpoint (seL4
/// Endpoint) or Notification object. The page is reserved in the untyped bitmap
/// and zeroed; destroying the object later clears the bitmap page again
/// (Untyped_Revoke / destroy reclaim path).
pub fn untyped_retype_pagetable(untyped_id: u64, offset: u64) -> Option<u64> {
    let (_base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 { return None; }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let frame = crate::pagetable::alloc_table_frame()?;
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::PageTable, frame, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    pmm::free_frame(frame);
    None
}

pub fn untyped_retype_iommu(untyped_id: u64, offset: u64) -> Option<u64> {
    let (_base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 { return None; }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let root = crate::vmm::iommu_create()?;
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::Iommu, frame: root, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    crate::vmm::iommu_destroy(root);
    None
}

pub fn untyped_retype_ept(untyped_id: u64, offset: u64) -> Option<u64> {
    // Reserve one untyped page as the Ept object's backing slot, then allocate
    // the EPT root table (like VSpace/NOTIF) from PMM.
    let (_base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 { return None; }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let root = crate::vmm::ept_create()?;
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::Ept, frame: root, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    crate::vmm::ept_destroy(root);
    None
}

pub fn untyped_retype_ep_notif(untyped_id: u64, offset: u64, ty: ObjType) -> Option<u64> {
    if ty != ObjType::Endpoint && ty != ObjType::Notification
        && ty != ObjType::Reply && ty != ObjType::CNode
        && ty != ObjType::SharedPage && ty != ObjType::IrqHandler { return None; }
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 {
            return None;
        }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, pmm::FRAME_SIZE) };
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                // SharedPage needs a unique user VA slot (same rule as create_full);
                // IrqHandler retyped from untyped defaults to IRQ line 0.
                let vslot = if ty == ObjType::SharedPage { alloc_va_slot() } else { 0 };
                let irq0 = if ty == ObjType::IrqHandler { 0u8 } else { 255u8 };
                (*objs())[i] = Entry {
                    live: true,
                    ty,
                    frame: phys,
                    mmio_base: 0,
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: irq0,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: vslot, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                if ty == ObjType::Endpoint {
                    if !ensure_epq(i) { free_obj_slot(i); return None; }
                    let q = alloc_ep_queue();
                    if q.is_null() { (*epq())[i] = core::ptr::null_mut(); free_obj_slot(i); return None; }
                    (*epq())[i] = q;
                }
                if ty == ObjType::CNode {
                    // A CNode owns a heap-allocated capability table (seL4 CNode).
                    let t = alloc::boxed::Box::new(crate::cap::CapTable::new());
                    let ptr = alloc::boxed::Box::into_raw(t);
                    (*objs())[i].cnode = ptr;
                }
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Split off a child Untyped object from a parent untyped: the child covers
/// `pages` pages at `offset` within the parent and becomes an independent untyped
/// node (seL4's hierarchical retype — the untyped forms a capability graph, not a
/// single flat bitmap). The child's pages are reserved in the parent's bitmap; on
/// child destroy they're returned to the parent. Returns the child object id.
pub fn untyped_split(parent_id: u64, offset: u64, pages: usize) -> Option<u64> {
    let (base, len) = untyped_info(parent_id)?;
    let bytes = (pages * pmm::FRAME_SIZE) as u64;
    if pages == 0 || pages > 4096
        || offset % pmm::FRAME_SIZE as u64 != 0
        || offset + bytes > len
    {
        return None;
    }
    let pidx = idx(parent_id)?;
    let first = (offset / pmm::FRAME_SIZE as u64) as usize;
     {
        for p in 0..pages {
            let pg = first + p;
            if pg / 64 >= (*ubits())[pidx].len() || ((*ubits())[pidx][pg / 64] >> (pg % 64)) & 1 != 0 {
                return None;
            }
        }
        // Reserve the child's pages in the parent's bitmap (the parent now owns a
        // sub-tree; these pages are accounted to the child).
        for p in 0..pages {
            let pg = first + p;
            (*ubits())[pidx][pg / 64] |= 1 << (pg % 64);
        }
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64];
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Untyped,
                    frame: base + offset,
                    mmio_base: parent_id, // back-pointer: capability-graph parent
                    mmio_len: bytes,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Parent untyped id of a (possibly split) untyped child, or None for a root
/// untyped. Lets callers walk the untyped capability graph.
pub fn untyped_parent(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped && (*objs())[i].mmio_base != 0 {
                Some((*objs())[i].mmio_base)
            } else { None }
        },
        None => None,
    }
}

/// seL4 Untyped_Revoke: destroy every object retyped from `untyped_id` (its
/// whole retype subtree) and clear their pages in the untyped bitmap so the
/// memory can be retyped again. Split child untyped caps are left intact (their
/// own page ranges stay reserved in this untyped); the untyped itself and any
/// parent untyped in the capability graph are never destroyed. Returns the
/// number of derived objects revoked.
pub fn untyped_revoke(untyped_id: u64) -> usize {
    let (base, len) = match untyped_info(untyped_id) {
        Some(v) => v,
        None => return 0,
    };
    let mut total = 0usize;
    // Repeated passes: destroying an object can revoke caps and in turn make
    // more work (e.g. a TCB finalise); loop until no live derived object remains
    // in this untyped's physical range.
    loop {
        let mut victims = alloc::vec::Vec::new();
         {
            for i in 0..objs().len() {
                let e = &(*objs())[i];
                if !e.live || !e.from_untyped || e.frame == 0 { continue; }
                // Never destroy an untyped container from here (the revoke
                // target itself or a split child shares the physical range).
                if e.ty == ObjType::Untyped { continue; }
                if e.frame >= base && e.frame < base + len {
                    victims.push(OBJ_ID_BASE + (i as u64) + 1);
                }
            }
        }
        if victims.is_empty() { break; }
        for id in victims {
            let n = destroy(id);
            total += 1;
            let _ = n;
        }
        // Defensive: if a victim could not be destroyed (should not happen), bail
        // rather than loop forever.
        if total > 1024 { break; }
    }
    total
}

/// Clear the untyped allocation bits covering [frame, frame+pages*4K) in the
/// INNERMOST untyped that owns that physical range (retype-on-demand reclaim on
/// destroy).
///
/// When an untyped has been split (`untyped_split`), the child range is a
/// sub-range of the parent's, and the parent's bitmap keeps the child's pages
/// reserved so the parent can never hand out a page owned by a live child. A
/// destroyed object carved from the child must therefore clear ONLY the child
/// bitmap (the innermost covering untyped = the smallest range); clearing the
/// parent too would free pages that the child still owns and allow the parent
/// to retype them (double allocation of the same physical page).
pub(crate) fn clear_untyped_bits_for(frame: u64, pages: usize) {
     {
        let mut best: Option<usize> = None;
        let mut best_len = u64::MAX;
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Untyped && e.frame != 0 {
                let ub = e.frame;
                let ul = e.mmio_len;
                if frame >= ub && frame < ub + ul && ul < best_len {
                    best = Some(i);
                    best_len = ul;
                }
            }
        }
        if let Some(i) = best {
            let ub = (*objs())[i].frame;
            if frame >= ub {
                let first = ((frame - ub) / pmm::FRAME_SIZE as u64) as usize;
                for p in 0..pages {
                    let pg = first + p;
                    if pg / 64 < (*ubits())[i].len() {
                        (*ubits())[i][pg / 64] &= !(1u64 << (pg % 64));
                    }
                }
            }
        }
    }
}
