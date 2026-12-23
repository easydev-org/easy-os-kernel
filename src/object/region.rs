//! Object subsystem: region.

use super::*;
use crate::pmm;

/// Create a contiguous shared region of `pages` frames; returns its id.
pub fn create_region(pages: usize) -> Option<u64> {
    if pages == 0 || pages > max_alloc_pages() {
        return None;
    }
    // Prefer carving from the boot untyped pool (root-task style). If it is
    // exhausted, fall back to a direct contiguous allocation.
    let (base, from_untyped) = match carve_boot_untyped(pages) {
        Some(b) => (b, true),
        None => (pmm::alloc_contiguous(pages)?, false),
    };
    if base == 0 {
        return None;
    }
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, pages * pmm::FRAME_SIZE) };
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                let mut e = DEAD;
                e.live = true; e.ty = ObjType::SharedRegion; e.frame = base;
                e.mmio_len = (pages * pmm::FRAME_SIZE) as u64;
                e.from_untyped = from_untyped; e.va_slot = alloc_va_slot();
                (*objs())[i] = e;
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// (physical base, total bytes) of a live SharedRegion.
pub fn region_info(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
                Some(((*objs())[i].frame, (*objs())[i].mmio_len))
            } else {
                None
            }
        },
        None => None,
    }
}

/// Number of frames backing region `id`.
pub fn region_pages(id: u64) -> Option<usize> {
    let i = idx(id)?;
     {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
            Some(((*objs())[i].mmio_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE)
        } else {
            None
        }
    }
}

/// Host-physical frame of page `p` of region `id`. For a contiguous region this is
/// base + p*FRAME_SIZE; for a scatter region it is the p-th recorded frame.
pub fn region_frame(id: u64, p: usize) -> Option<u64> {
    let i = idx(id)?;
    let contiguous_base =  {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
            (*objs())[i].frame
        } else {
            return None;
        }
    };
    let list =  { &(*rframes())[i] };
    if list.is_empty() {
        Some(contiguous_base + (p as u64) * pmm::FRAME_SIZE as u64)
    } else {
        list.get(p).copied()
    }
}

/// True if region `id` is backed by a (non-contiguous) frame list.
pub fn region_is_scatter(id: u64) -> bool {
    match idx(id) {
        Some(i) =>  { !(*rframes())[i].is_empty() },
        None => false,
    }
}

/// Create a SharedRegion of `pages` pages backed by `pages` INDIVIDUAL frames
/// (non-contiguous). This is the seL4 root-task pattern: a region is a set of
/// frames, not one physical run. Returns the region id or None.
pub fn create_region_scatter(pages: usize) -> Option<u64> {
    if pages == 0 || pages > max_alloc_pages() {
        return None;
    }
    let mut frames: alloc::vec::Vec<u64> = alloc::vec::Vec::with_capacity(pages);
    for _ in 0..pages {
        match pmm::alloc_frame() {
            Some(f) => frames.push(f),
            None => {
                // roll back the partial allocation
                for &g in frames.iter() { pmm::free_frame(g); }
                return None;
            }
        }
    }
    // Zero each frame (the kernel identity-maps all RAM, so this dereferences fine).
    for &f in frames.iter() {
        unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
    }
     {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                let mut e = DEAD;
                e.live = true; e.ty = ObjType::SharedRegion; e.frame = frames[0];
                e.mmio_len = (pages * pmm::FRAME_SIZE) as u64;
                e.va_slot = alloc_va_slot();
                (*objs())[i] = e;
                (*rframes())[i] = frames;
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

