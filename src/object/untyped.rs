//! Object subsystem: untyped.

use super::*;
use crate::pmm;
use crate::abi::*;
use core::sync::atomic::Ordering;

#[inline]
pub(crate) fn max_alloc_pages() -> usize {
    (pmm::ram_top() / pmm::FRAME_SIZE as u64) as usize
}

fn init_entry(ty: ObjType, frame: u64, len: u64, from_untyped: bool) -> Entry {
    let mut e = DEAD;
    e.live = true;
    e.ty = ty;
    e.frame = frame;
    e.mmio_len = len;
    e.from_untyped = from_untyped;
    e.waiter = -1;
    e.bound_tcb = -1;
    e.irq = 255;
    e.tcb_tid = -1;
    e.sc_tcb = -1;
    e.reply_to = -1;
    e
}

fn take_slot(mut e: Entry) -> Option<u64> {
    reserve_one_obj();
    for i in FreeObjSlots::new() {
        if !(*objs())[i].live {
            (*objs())[i] = e;
            return Some(OBJ_ID_BASE + (i as u64) + 1);
        }
    }
    let _ = &mut e;
    None
}

/// seL4 untyped free-index bookkeeping: each object carved from an untyped
/// increments the untyped's child count and records its owning untyped.
pub(crate) fn untyped_add_child(untyped_id: u64, obj_id: u64) {
    if let (Some(ui), Some(oi)) = (idx(untyped_id), idx(obj_id)) {
        (*objs())[ui].untyped_children = (*objs())[ui].untyped_children.saturating_add(1);
        (*objs())[oi].untyped_parent = untyped_id;
    }
}

pub(crate) fn untyped_remove_child(obj_id: u64) {
    if let Some(oi) = idx(obj_id) {
        let parent = (*objs())[oi].untyped_parent;
        (*objs())[oi].untyped_parent = 0;
        if let Some(ui) = idx(parent) {
            if (*objs())[ui].live && (*objs())[ui].ty == ObjType::Untyped {
                (*objs())[ui].untyped_children = (*objs())[ui].untyped_children.saturating_sub(1);
            }
        }
    }
}

pub fn untyped_has_children(id: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped => (*objs())[i].untyped_children > 0,
        _ => false,
    }
}

/// seL4 object size in bits (`getObjectSize`).
pub fn object_size_bits(new_type: u64, user_obj_size: u64) -> Option<u32> {
    let bits = match new_type {
        OT_UNTYPED => user_obj_size as u32,
        OT_TCB => TCB_BITS,
        OT_ENDPOINT => ENDPOINT_BITS,
        OT_NOTIFICATION => NOTIFICATION_BITS,
        OT_CAP_TABLE => SLOT_BITS + user_obj_size as u32,
        OT_SCHED_CONTEXT => user_obj_size as u32,
        OT_REPLY => REPLY_BITS,
        _ => return arch_object_size_bits(new_type, user_obj_size),
    };
    Some(bits)
}

pub fn arch_object_size_bits(new_type: u64, _user_obj_size: u64) -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        let b = match new_type {
            OT_X86_PDPT => PAGE_TABLE_BITS,
            OT_X64_PML4 => PAGE_TABLE_BITS,
            OT_X64_HUGE_PAGE => HUGE_PAGE_BITS,
            OT_X86_4K => PAGE_BITS,
            OT_X86_LARGE_PAGE => LARGE_PAGE_BITS,
            OT_X86_PAGE_TABLE => PAGE_TABLE_BITS,
            OT_X86_PAGE_DIRECTORY => PAGE_TABLE_BITS,
            OT_X86_IO_PAGE_TABLE => PAGE_TABLE_BITS,
            OT_X86_VCPU => 12,
            _ => return None,
        };
        return Some(b);
    }
    #[cfg(target_arch = "aarch64")]
    {
        let b = match new_type {
            OT_ARM_HUGE_PAGE => HUGE_PAGE_BITS,
            OT_ARM_VSPACE => VSPACE_BITS,
            OT_ARM_SMALL_PAGE => PAGE_BITS,
            OT_ARM_LARGE_PAGE => LARGE_PAGE_BITS,
            OT_ARM_PAGE_TABLE => PAGE_TABLE_BITS,
            OT_ARM_VCPU => 12,
            _ => return None,
        };
        return Some(b);
    }
    #[cfg(target_arch = "riscv64")]
    {
        let b = match new_type {
            OT_RISCV_GIGA_PAGE => HUGE_PAGE_BITS,
            OT_RISCV_4K_PAGE => PAGE_BITS,
            OT_RISCV_MEGA_PAGE => LARGE_PAGE_BITS,
            OT_RISCV_PAGE_TABLE => PAGE_TABLE_BITS,
            _ => return None,
        };
        return Some(b);
    }
}

/// Retype one object of `new_type` at physical address `base`, returning its
/// object id. Used by the generic Untyped_Retype implementation.
pub fn retype_one(new_type: u64, base: u64, user_size: u64, device: bool) -> Option<(u64, crate::cap::ObjKind)> {
    use crate::cap::ObjKind;
    let ty = match new_type {
        OT_UNTYPED => ObjType::Untyped,
        OT_TCB => ObjType::Tcb,
        OT_ENDPOINT => ObjType::Endpoint,
        OT_NOTIFICATION => ObjType::Notification,
        OT_CAP_TABLE => ObjType::CNode,
        OT_SCHED_CONTEXT => ObjType::SchedContext,
        OT_REPLY => ObjType::Reply,
        _ => {
            #[cfg(target_arch = "x86_64")]
            match new_type {
                OT_X64_PML4 => {
                    let root = crate::arch::new_kernel_space();
                    let mut e = init_entry(ObjType::VSpace, base, 0, true);
                    e.mmio_base = root; e.frame_size = 4096;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::VSpace(id)));
                }
                OT_X86_PAGE_TABLE => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.frame_size = 0x100 | 3;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X86_PAGE_DIRECTORY => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.frame_size = 0x100 | 2;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X86_PDPT => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.frame_size = 0x100 | 1;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X64_HUGE_PAGE | OT_X86_LARGE_PAGE | OT_X86_4K => {
                    let sz = if new_type == OT_X64_HUGE_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_X86_LARGE_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    let mut e = init_entry(ObjType::Frame, base, 0, true);
                    e.frame_size = sz;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Frame(id)));
                }
                OT_X86_VCPU => {
                    let mut e = init_entry(ObjType::Vcpu, base, 0, true);
                    e.frame_size = 4096;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Vcpu(id)));
                }
                OT_X86_IO_PAGE_TABLE => {
                    let mut e = init_entry(ObjType::IoPageTable, base, 0, true);
                    e.frame_size = 4096;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::IoPageTable(id)));
                }
                _ => {}
            }
            #[cfg(target_arch = "aarch64")]
            match new_type {
                OT_ARM_VSPACE => {
                    let root = crate::arch::new_kernel_space();
                    let mut e = init_entry(ObjType::VSpace, base, 0, true);
                    e.mmio_base = root; e.frame_size = 4096;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::VSpace(id)));
                }
                OT_ARM_PAGE_TABLE => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.frame_size = 0x100 | 3;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_ARM_HUGE_PAGE | OT_ARM_LARGE_PAGE | OT_ARM_SMALL_PAGE => {
                    let sz = if new_type == OT_ARM_HUGE_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_ARM_LARGE_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    let mut e = init_entry(ObjType::Frame, base, 0, true);
                    e.frame_size = sz;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Frame(id)));
                }
                OT_ARM_VCPU => {
                    let mut e = init_entry(ObjType::Vcpu, base, 0, true);
                    e.frame_size = 4096;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Vcpu(id)));
                }
                _ => {}
            }
            #[cfg(target_arch = "riscv64")]
            match new_type {
                OT_RISCV_GIGA_PAGE | OT_RISCV_MEGA_PAGE | OT_RISCV_4K_PAGE => {
                    let sz = if new_type == OT_RISCV_GIGA_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_RISCV_MEGA_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    let mut e = init_entry(ObjType::Frame, base, 0, true);
                    e.frame_size = sz;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Frame(id)));
                }
                OT_RISCV_PAGE_TABLE => {
                    if user_size == 0 {
                        let root = crate::arch::new_kernel_space();
                        let mut e = init_entry(ObjType::VSpace, base, 0, true);
                        e.mmio_base = root; e.frame_size = 4096;
                        let id = take_slot(e)?;
                        return Some((id, ObjKind::VSpace(id)));
                    }
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.frame_size = 0x100 | 3;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                _ => {}
            }
            return None;
        }
    };
    let (ty, id, kind) = match ty {
        ObjType::Endpoint => {
            let mut e = init_entry(ObjType::Endpoint, base, 0, true);
            e.frame_size = 0;
            let id = take_slot(e)?;
            let i = idx(id)?;
            if !ensure_epq(i) { free_obj_slot(i); return None; }
            let q = alloc_ep_queue();
            if q.is_null() { free_obj_slot(i); return None; }
            (*epq())[i] = q;
            (ty, id, ObjKind::Endpoint(id))
        }
        ObjType::Notification => {
            let id = take_slot(init_entry(ObjType::Notification, base, 0, true))?;
            (ty, id, ObjKind::Notification(id))
        }
        ObjType::Reply => {
            let id = take_slot(init_entry(ObjType::Reply, base, 0, true))?;
            (ty, id, ObjKind::Reply(id))
        }
        ObjType::SchedContext => {
            let id = take_slot(init_entry(ObjType::SchedContext, base, 0, true))?;
            (ty, id, ObjKind::SchedContext(id, user_size as u32))
        }
        ObjType::CNode => {
            let id = take_slot(init_entry(ObjType::CNode, base, 0, true))?;
            let i = idx(id)?;
            let mut t = alloc::boxed::Box::new(crate::cap::CapTable::new());
            if !t.init(user_size as u8) { free_obj_slot(i); return None; }
            (*objs())[i].cnode = alloc::boxed::Box::into_raw(t);
            (ty, id, ObjKind::CNode(id))
        }
        ObjType::Tcb => {
            // TCB: initialize the embedded CNode slots to empty and register it.
            let id = take_slot(init_entry(ObjType::Tcb, base, 0, true))?;
            (ty, id, ObjKind::Tcb(id))
        }
        ObjType::Untyped => {
            let id = take_slot(init_entry(ObjType::Untyped, base, 0, true))?;
            (ty, id, ObjKind::Untyped(id))
        }
        ObjType::SharedPage | ObjType::SharedRegion | ObjType::Device | ObjType::IrqControl
        | ObjType::IrqHandler | ObjType::IoPort | ObjType::VSpace | ObjType::PageTable
        | ObjType::Frame | ObjType::Vcpu | ObjType::Ept | ObjType::Iommu | ObjType::IoPageTable => {
            return None;
        }
        _ => return None,
    };
    let _ = device;
    let _ = id;
    Some((id, kind))
}

pub fn create_boot_untyped(base: u64, bytes: u64) -> Option<u64> {
    crate::pmm::set_boot_untyped_range(base, bytes);
    if base == 0 || bytes == 0 || bytes % pmm::FRAME_SIZE as u64 != 0 { return None; }
    let pages = (bytes / pmm::FRAME_SIZE as u64) as usize;
    let id = take_slot(init_entry(ObjType::Untyped, base, bytes, false))?;
    if let Some(i) = idx(id) { (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64]; }
    BOOT_UNTYPED_ID.store(id, Ordering::Relaxed);
    Some(id)
}

pub fn boot_untyped_id() -> u64 { BOOT_UNTYPED_ID.load(Ordering::Relaxed) }

pub fn untyped_info(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped => {
            Some(((*objs())[i].frame, (*objs())[i].mmio_len))
        }
        _ => None,
    }
}

pub const FRAME_SIZE_SMALL: u64 = 4096;
pub const FRAME_SIZE_LARGE: u64 = 0x20_0000;
pub const FRAME_SIZE_HUGE: u64 = 0x4000_0000;

fn mark_pages(uidx: usize, first_page: usize, npages: usize) -> bool {
    unsafe {
        if first_page + npages > (*ubits())[uidx].len() * 64 { return false; }
        for p in 0..npages {
            let pg = first_page + p;
            if ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0 { return false; }
        }
        for p in 0..npages {
            let pg = first_page + p;
            (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
        }
        true
    }
}

pub fn untyped_retype_frame_sized(untyped_id: u64, offset: u64, size: u64) -> Option<u64> {
    if size != FRAME_SIZE_SMALL && size != FRAME_SIZE_LARGE && size != FRAME_SIZE_HUGE { return None; }
    let (base, len) = untyped_info(untyped_id)?;
    if offset % size != 0 || offset + size > len { return None; }
    let phys = base + offset;
    if phys % size != 0 { return None; }
    let uidx = idx(untyped_id)?;
    let first_page = (offset / pmm::FRAME_SIZE as u64) as usize;
    let npages = (size / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, first_page, npages) { return None; }
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, size as usize) };
    let mut e = init_entry(ObjType::Frame, phys, 0, true);
    e.frame_size = size;
    take_slot(e)
}

pub fn frame_size(id: u64) -> u64 {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame => {
            let sz = (*objs())[i].frame_size;
            if sz == 0 { FRAME_SIZE_SMALL } else { sz }
        }
        _ => FRAME_SIZE_SMALL,
    }
}

pub fn frame_info(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame => Some((*objs())[i].frame),
        _ => None,
    }
}

pub fn untyped_retype_region(untyped_id: u64, offset: u64, pages: usize) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    let bytes = (pages * pmm::FRAME_SIZE) as u64;
    if pages == 0 || offset % pmm::FRAME_SIZE as u64 != 0 || offset + bytes > len { return None; }
    let uidx = idx(untyped_id)?;
    let first = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, first, pages) { return None; }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, bytes as usize) };
    let mut e = init_entry(ObjType::SharedRegion, phys, bytes, true);
    e.va_slot = alloc_va_slot();
    take_slot(e)
}

#[allow(dead_code)]
pub fn init_boot_untyped(pages: usize) {
    if pages == 0 || pages > max_alloc_pages() { return; }
    if let Some(base) = pmm::alloc_contiguous(pages) {
        BOOT_UNTYPED_BASE.store(base, Ordering::Relaxed);
        BOOT_UNTYPED_LEN.store((pages * pmm::FRAME_SIZE) as u64, Ordering::Relaxed);
        unsafe { *BOOT_UNTYPED_OFF.get() = 0; }
    }
}

pub(crate) fn carve_boot_untyped(pages: usize) -> Option<u64> {
    let need = (pages * pmm::FRAME_SIZE) as u64;
    let base = BOOT_UNTYPED_BASE.load(Ordering::Relaxed);
    let len = BOOT_UNTYPED_LEN.load(Ordering::Relaxed);
    unsafe {
        let off = *BOOT_UNTYPED_OFF.get();
        if base == 0 || off + need > len { return None; }
        let phys = base + off;
        *BOOT_UNTYPED_OFF.get() = off + need;
        Some(phys)
    }
}

pub(crate) fn retype_metadata_obj(untyped_id: u64, offset: u64, ty: ObjType) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, page, 1) { return None; }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, pmm::FRAME_SIZE) };
    let mut kstack = 0u64;
    if ty == ObjType::Tcb {
        let kpages = (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
        if !mark_pages(uidx, page + 1, kpages) { return None; }
        kstack = base + offset + pmm::FRAME_SIZE as u64;
        unsafe { core::ptr::write_bytes(kstack as *mut u8, 0, kpages * pmm::FRAME_SIZE) };
    }
    let mut e = init_entry(ty, phys, 0, true);
    e.frame_size = 4096;
    e.tcb_kstack = kstack;
    take_slot(e)
}

pub fn untyped_retype_tcb(untyped_id: u64, offset: u64) -> Option<u64> {
    retype_metadata_obj(untyped_id, offset, ObjType::Tcb)
}

pub fn untyped_retype_sched_context(untyped_id: u64, offset: u64) -> Option<u64> {
    retype_metadata_obj(untyped_id, offset, ObjType::SchedContext)
}

pub fn untyped_retype_vspace(untyped_id: u64, offset: u64) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, page, 1) { return None; }
    let root = crate::arch::new_kernel_space();
    let mut e = init_entry(ObjType::VSpace, base + offset, 0, true);
    e.mmio_base = root;
    e.frame_size = 4096;
    take_slot(e)
}

pub fn untyped_retype_pagetable(untyped_id: u64, offset: u64) -> Option<u64> {
    let (_base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, page, 1) { return None; }
    let frame = crate::pagetable::alloc_table_frame()?;
    let mut e = init_entry(ObjType::PageTable, frame, 0, true);
    e.frame_size = 4096;
    let id = take_slot(e);
    if id.is_none() { pmm::free_frame(frame); }
    id
}

pub fn untyped_retype_iommu(untyped_id: u64, offset: u64) -> Option<u64> {
    let (_base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, page, 1) { return None; }
    let root = crate::vmm::iommu_create()?;
    let mut e = init_entry(ObjType::Iommu, root, 0, true);
    e.frame_size = 4096;
    let id = take_slot(e);
    if id.is_none() { crate::vmm::iommu_destroy(root); }
    id
}

pub fn untyped_retype_ept(untyped_id: u64, offset: u64) -> Option<u64> {
    let (_base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, page, 1) { return None; }
    let root = crate::vmm::ept_create()?;
    let mut e = init_entry(ObjType::Ept, root, 0, true);
    e.frame_size = 4096;
    let id = take_slot(e);
    if id.is_none() { crate::vmm::ept_destroy(root); }
    id
}

pub fn untyped_retype_ep_notif(untyped_id: u64, offset: u64, ty: ObjType) -> Option<u64> {
    if ty != ObjType::Endpoint && ty != ObjType::Notification
        && ty != ObjType::Reply && ty != ObjType::CNode
        && ty != ObjType::SharedPage && ty != ObjType::IrqHandler
        && ty != ObjType::IrqControl { return None; }
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(uidx, page, 1) { return None; }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, pmm::FRAME_SIZE) };
    let mut e = init_entry(ty, phys, 0, true);
    if ty == ObjType::SharedPage { e.va_slot = alloc_va_slot(); }
    if ty == ObjType::IrqHandler { e.irq = 0; }
    let id = take_slot(e)?;
    let i = idx(id)?;
    if ty == ObjType::Endpoint {
        if !ensure_epq(i) { free_obj_slot(i); return None; }
        let q = alloc_ep_queue();
        if q.is_null() { free_obj_slot(i); return None; }
        (*epq())[i] = q;
    }
    if ty == ObjType::CNode {
        let t = alloc::boxed::Box::new(crate::cap::CapTable::new());
        (*objs())[i].cnode = alloc::boxed::Box::into_raw(t);
    }
    Some(id)
}

pub fn untyped_split(parent_id: u64, offset: u64, pages: usize) -> Option<u64> {
    let (base, len) = untyped_info(parent_id)?;
    let bytes = (pages * pmm::FRAME_SIZE) as u64;
    if pages == 0 || pages > 4096 || offset % pmm::FRAME_SIZE as u64 != 0 || offset + bytes > len { return None; }
    let pidx = idx(parent_id)?;
    let first = (offset / pmm::FRAME_SIZE as u64) as usize;
    if !mark_pages(pidx, first, pages) { return None; }
    let id = take_slot(init_entry(ObjType::Untyped, base + offset, bytes, true))?;
    let i = idx(id)?;
    (*objs())[i].mmio_base = parent_id;
    (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64];
    Some(id)
}

pub fn untyped_revoke(untyped_id: u64) -> usize {
    let (base, len) = match untyped_info(untyped_id) { Some(v) => v, None => return 0 };
    let mut total = 0usize;
    loop {
        let mut victims = alloc::vec::Vec::new();
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || !e.from_untyped || e.frame == 0 { continue; }
            if e.ty == ObjType::Untyped { continue; }
            if e.frame >= base && e.frame < base + len { victims.push(OBJ_ID_BASE + (i as u64) + 1); }
        }
        if victims.is_empty() { break; }
        for id in victims { let _ = destroy(id); total += 1; }
        if total > 1024 { break; }
    }
    total
}

pub(crate) fn clear_untyped_bits_for(frame: u64, pages: usize) {
    let mut best: Option<usize> = None;
    let mut best_len = u64::MAX;
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::Untyped && e.frame != 0 {
            let (ub, ul) = (e.frame, e.mmio_len);
            if frame >= ub && frame < ub + ul && ul < best_len { best = Some(i); best_len = ul; }
        }
    }
    if let Some(i) = best {
        let ub = (*objs())[i].frame;
        if frame >= ub {
            let first = ((frame - ub) / pmm::FRAME_SIZE as u64) as usize;
            for p in 0..pages {
                let pg = first + p;
                if pg / 64 < (*ubits())[i].len() { (*ubits())[i][pg / 64] &= !(1u64 << (pg % 64)); }
            }
        }
    }
}
