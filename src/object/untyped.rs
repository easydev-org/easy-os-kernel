//! Object subsystem: untyped.
#![allow(dead_code)]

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
    e
}

fn take_slot(mut e: Entry) -> Option<u64> {
    let i = alloc_obj_slot()?;
    e.slot = i as u32;
    (*objs())[i] = e;
    Some(crate::object::obj_id_at(i))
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
            OT_X86_VCPU => 14,
            OT_X86_EPT_PML4 | OT_X86_EPT_PDPT | OT_X86_EPT_PD | OT_X86_EPT_PT => PAGE_TABLE_BITS,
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
                    // seL4 VSpace root: the page-table page is the object's own
                    // untyped memory; copyGlobalMappings initialises PML4[0].
                    let _ = crate::arch::x86_64::paging::init_vspace_root(base);
                    let mut e = init_entry(ObjType::VSpace, base, 0, true);
                    e.fr.size = (4096) as u32;
                    let i = alloc_obj_slot()?;
                    if !place_object_entry(i, e, base + VSPACE_ENTRY_OFF as u64) {
                        free_obj_slot(i); return None;
                    }
                    let id = obj_id_at(i);
                    return Some((id, ObjKind::VSpace(id)));
                }
                OT_X86_PAGE_TABLE => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.fr.size = (3) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X86_PAGE_DIRECTORY => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.fr.size = (2) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X86_PDPT => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.fr.size = (1) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_X64_HUGE_PAGE | OT_X86_LARGE_PAGE | OT_X86_4K => {
                    let sz = if new_type == OT_X64_HUGE_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_X86_LARGE_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    let mut e = init_entry(ObjType::Frame, base, 0, true);
                    e.fr.size = (sz) as u32;
                    e.fr.device = device;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Frame(id)));
                }
                OT_X86_VCPU => {
                    // seL4 Arch_createObject(seL4_X86_VCPUObject): the VCPU
                    // object lives in 2^14 bytes carved from the untyped; the
                    // last 64 bytes hold the object's Entry record.
                    let _ = crate::vmm::create(base);
                    let mut e = init_entry(ObjType::Vcpu, base, 0, true);
                    e.frame = base;
                    e.fr.size = (1 << 14) as u32;
                    let i = alloc_obj_slot()?;
                    if !place_object_entry(i, e,
                        base + crate::arch::x86_64::vmm::VCPU_ENTRY_OFF) {
                        free_obj_slot(i); return None;
                    }
                    let id = obj_id_at(i);
                    return Some((id, ObjKind::Vcpu(id)));
                }
                OT_X86_EPT_PML4 => {
                    // seL4 Arch_createObject(seL4_X86_EPTPML4Object): the EPT
                    // PML4 table page is the object's own untyped memory (already
                    // zeroed by Untyped_Retype), not a PMM allocation.
                    let mut e = init_entry(ObjType::EptPml4, base, 0, true);
                    e.frame = base; e.fr.size = (4096) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::EptPml4(id)));
                }
                OT_X86_EPT_PDPT => {
                    let mut e = init_entry(ObjType::EptPdpt, base, 0, true);
                    e.frame = base; e.fr.size = (4096) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::EptPdpt(id)));
                }
                OT_X86_EPT_PD => {
                    let mut e = init_entry(ObjType::EptPd, base, 0, true);
                    e.frame = base; e.fr.size = (4096) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::EptPd(id)));
                }
                OT_X86_EPT_PT => {
                    let mut e = init_entry(ObjType::EptPt, base, 0, true);
                    e.frame = base; e.fr.size = (4096) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::EptPt(id)));
                }
                OT_X86_IO_PAGE_TABLE => {
                    let mut e = init_entry(ObjType::IoPageTable, base, 0, true);
                    e.frame = base; e.fr.size = (4096) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::IoPageTable(id)));
                }
                _ => {}
            }
            #[cfg(target_arch = "aarch64")]
            match new_type {
                OT_ARM_VSPACE => {
                    let _ = crate::arch::aarch64::paging::init_vspace_root(base);
                    let mut e = init_entry(ObjType::VSpace, base, 0, true);
                    e.fr.size = (4096) as u32;
                    let i = alloc_obj_slot()?;
                    if !place_object_entry(i, e, base + VSPACE_ENTRY_OFF as u64) {
                        free_obj_slot(i); return None;
                    }
                    let id = obj_id_at(i);
                    return Some((id, ObjKind::VSpace(id)));
                }
                OT_ARM_PAGE_TABLE => {
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.fr.size = (3) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                OT_ARM_HUGE_PAGE | OT_ARM_LARGE_PAGE | OT_ARM_SMALL_PAGE => {
                    let sz = if new_type == OT_ARM_HUGE_PAGE { FRAME_SIZE_HUGE }
                             else if new_type == OT_ARM_LARGE_PAGE { FRAME_SIZE_LARGE }
                             else { FRAME_SIZE_SMALL };
                    let mut e = init_entry(ObjType::Frame, base, 0, true);
                    e.fr.size = (sz) as u32;
                    e.fr.device = device;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Frame(id)));
                }
                OT_ARM_VCPU => {
                    // seL4 Arch_createObject(seL4_ARM_VCPUObject): the VCPU state
                    // lives in the 4 KiB object's untyped memory at `base`; the
                    // last 64 bytes hold the object's Entry record.
                    let _ = crate::vmm::create(base);
                    let mut e = init_entry(ObjType::Vcpu, base, 0, true);
                    e.frame = base;
                    e.fr.size = (4096) as u32;
                    let i = alloc_obj_slot()?;
                    if !place_object_entry(i, e,
                        base + crate::arch::aarch64::vmm::VCPU_ENTRY_OFF) {
                        free_obj_slot(i); return None;
                    }
                    let id = obj_id_at(i);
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
                    e.fr.size = (sz) as u32;
                    e.fr.device = device;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::Frame(id)));
                }
                OT_RISCV_PAGE_TABLE => {
                    if user_size == 0 {
                        let root = crate::arch::new_kernel_space();
                        let mut e = init_entry(ObjType::VSpace, base, 0, true);
                        e.frame = root; e.fr.size = (4096) as u32;
                        let i = alloc_obj_slot()?;
                        if !place_object_entry(i, e, root + VSPACE_ENTRY_OFF as u64) {
                            free_obj_slot(i); return None;
                        }
                        let id = obj_id_at(i);
                        return Some((id, ObjKind::VSpace(id)));
                    }
                    let mut e = init_entry(ObjType::PageTable, base, 0, true);
                    e.fr.size = (3) as u32;
                    let id = take_slot(e)?;
                    return Some((id, ObjKind::PageTable(id)));
                }
                _ => {}
            }
            return None;
        }
    };
    let (_ty, id, kind) = match ty {
        ObjType::Endpoint => {
            let mut e = init_entry(ObjType::Endpoint, base, 0, true); e.from_untyped = true;
            e.fr.size = (0) as u32;
            e.mmio_len = 1u64 << ENDPOINT_BITS;
            let id = take_slot(e)?;
            (ty, id, ObjKind::Endpoint(id))
        }
        ObjType::Notification => {
            let mut e = init_entry(ObjType::Notification, base, 0, true);
            e.mmio_len = 1u64 << NOTIFICATION_BITS;
            crate::object::init_notification_object_memory(base);
            let id = take_slot(e)?;
            (ty, id, ObjKind::Notification(id))
        }
        ObjType::Reply => {
            let mut e = init_entry(ObjType::Reply, base, 0, true);
            e.mmio_len = 1u64 << REPLY_BITS;
            crate::object::init_reply_object_memory(base);
            let id = take_slot(e)?;
            (ty, id, ObjKind::Reply(id))
        }
        ObjType::SchedContext => {
            // seL4 createObject(SchedContext): sched_context_t + refill queue
            // live in the object's own untyped memory at `base`.
            let mut e = init_entry(ObjType::SchedContext, base, 0, true);
            e.mmio_len = 1u64 << (user_size as u32);
            crate::object::init_sched_context_memory(base, user_size as u32);
            let id = take_slot(e)?;
            (ty, id, ObjKind::SchedContext(id, user_size as u32))
        }
        ObjType::CNode => {
            // seL4 createObject(CNode): the cte_t array is the object's own
            // untyped memory (base .. base + 2^(user_size + SlotBits)).
            let id = take_slot(init_entry(ObjType::CNode, base, 0, true))?;
            let i = idx(id)?;
            if !(*objs())[i].cnode.init_in_place(base, user_size as u8) {
                free_obj_slot(i);
                return None;
            }
            (ty, id, ObjKind::CNode(id))
        }
        ObjType::Tcb => {
            // seL4 createObject(TCB): the object's own untyped memory holds the
            // embedded CNode cte array at offset 0 (TCB_CNODE_RADIX = 4 -> 16
            // slots), the TCB kernel state right after it, and the TCB's own
            // bookkeeping `Entry` record (the object pointer) at the top of
            // the object page.
            let bytes = 1u64 << TCB_BITS;
            if base == 0 || (base as usize) & 7 != 0 { return None; }
            let i = alloc_obj_slot()?;
            let mut e = init_entry(ObjType::Tcb, base, bytes, true);
            e.slot = i as u32;
            let ep = (base + crate::cap::tcb_entry_offset() as u64) as *mut Entry;
            unsafe { core::ptr::write(ep, e); }
            if !objs().set_entry_ptr(i, ep) {
                free_obj_slot(i);
                return None;
            }
            crate::object::init_tcb_object_memory(base);
            let id = obj_id_at(i);
            (ty, id, ObjKind::Tcb(id))
        }
        ObjType::Untyped => {
            // seL4 createObject(seL4_UntypedObject): the child untyped covers the
            // full 2^user_size block, has a fresh free-index bitmap, and carries
            // the device flag so it can be retyped again (audit 2.2).
            let bytes = 1u64 << (user_size as u32);
            let mut e = init_entry(ObjType::Untyped, base, bytes, true);
            e.fr.device = device;
            let id = take_slot(e)?;
            let pages = (bytes / pmm::FRAME_SIZE as u64) as usize;
            let _ = pages;
            (ty, id, ObjKind::Untyped(id))
        }
        ObjType::IrqControl | ObjType::IrqHandler | ObjType::IoPort | ObjType::VSpace
        | ObjType::PageTable | ObjType::Frame | ObjType::Vcpu
        | ObjType::EptPml4 | ObjType::EptPdpt | ObjType::EptPd | ObjType::EptPt => {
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
    let _ = pages;
    BOOT_UNTYPED_ID.store(id, Ordering::Relaxed);
    Some(id)
}

/// Create a device untyped covering a platform MMIO window (seL4 device untyped:
/// the range is NOT RAM, never zeroed, never returned to the PMM; only Frames may
/// be retyped from it).
pub fn create_device_untyped(base: u64, bytes: u64) -> Option<u64> {
    if base == 0 || bytes == 0 || !bytes.is_power_of_two() || base & (bytes - 1) != 0 { return None; }
    if bytes < pmm::FRAME_SIZE as u64 { return None; }
    let pages = (bytes / pmm::FRAME_SIZE as u64) as usize;
    let mut e = init_entry(ObjType::Untyped, base, bytes, false);
    e.fr.device = true;
    let id = take_slot(e)?;
    let _ = pages;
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

pub fn frame_size(id: u64) -> u64 {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame => {
            let sz = (*objs())[i].fr.size as u64;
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

/// True when the Frame was retyped from a device untyped (MMIO).
pub fn frame_is_device(id: u64) -> bool {
    match idx(id) {
        Some(i) => (*objs())[i].live && (*objs())[i].ty == ObjType::Frame && (*objs())[i].fr.device,
        None => false,
    }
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

/// seL4 `cteRevoke` on an untyped: delete every descendant object carved from
/// this untyped region (including child untyped caps nested inside it, and
/// their descendants). No artificial cap: the revoke runs to completion.
pub fn untyped_revoke(untyped_id: u64) -> usize {
    let (base, len) = match untyped_info(untyped_id) { Some(v) => v, None => return 0 };
    let self_idx = idx(untyped_id);
    let mut total = 0usize;
    loop {
        let mut victims = alloc::vec::Vec::new();
        for i in 0..objs().len() {
            if Some(i) == self_idx { continue; }
            let e = &(*objs())[i];
            if !e.live || !e.from_untyped || e.frame == 0 { continue; }
            if e.frame >= base && e.frame < base + len {
                // seL4 MDB revoke only walks this untyped's derivation subtree;
                // do not destroy a sibling untyped's object that merely lies in
                // the same physical range.
                let oid = crate::object::obj_id_at(i);
                let mut p = e.untyped_parent;
                let mut desc = false;
                let mut guard = 0;
                while p != 0 && guard < 64 {
                    if p == untyped_id { desc = true; break; }
                    p = idx(p).map(|pi| (*objs())[pi].untyped_parent).unwrap_or(0);
                    guard += 1;
                }
                if oid == untyped_id || desc {
                    victims.push(oid);
                }
            }
        }
        if victims.is_empty() { break; }
        let mut destroyed = 0usize;
        for id in victims {
            let n = destroy(id);
            if n > 0 { destroyed += 1; }
            total += 1;
        }
        if destroyed == 0 { break; }
    }
    total
}

/// Untyped allocation is tracked solely by the capability's `free_index`
/// (seL4 model); there is no out-of-object allocation bitmap side table.
pub(crate) fn clear_untyped_bits_for(_frame: u64, _pages: usize) {}

/// seL4 `resetUntypedCap`: after revoking every child, the untyped is empty.
pub fn untyped_reset_children(id: u64) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped {
            (*objs())[i].untyped_children = 0;
        }
    }
}

/// seL4 `resetUntypedCap` allocation-state part: clear the untyped's page
/// bitmap so every frame is free again (called after all children are revoked).
pub fn untyped_reset_bits(_id: u64) {
    // The untyped's cap free_index is reset by the caller (Untyped_Retype);
    // no side-table bitmap exists to clear.
}
