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

pub(crate) fn init_entry(ty: ObjType, frame: u64, len: u64, _from_untyped: bool) -> Entry {
    let mut e = DEAD;
    e.live = true;
    e.ty = ty;
    e.frame = frame;
    e.mmio_len = len;
    e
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
    crate::arch::arch_syscall::arch_object_size_bits(new_type)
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
            return crate::arch::arch_syscall::retype_arch(new_type, base, user_size);
        }
    };
    let (_ty, id, kind) = match ty {
        ObjType::Endpoint => {
            // seL4 createObject(Endpoint): the 16 B endpoint_t lives in the
            // object's own untyped memory (already zeroed by Untyped_Retype =>
            // empty wait queues); the object id is the memory address.
            if !crate::object::endpoint_register(base) { return None; }
            let id = base;
            (ty, id, ObjKind::Endpoint(id))
        }
        ObjType::Notification => {
            let mut e = init_entry(ObjType::Notification, base, 0, true);
            e.mmio_len = 1u64 << NOTIFICATION_BITS;
            crate::object::init_notification_object_memory(base);
            let ep = base + NOTIFICATION_ENTRY_OFF as u64;
            if !place_object_entry(0, e, ep) { return None; }
            let id = ep;
            (ty, id, ObjKind::Notification(id))
        }
        ObjType::Reply => {
            // seL4 createObject(Reply): the 32 B reply_t lives in the object's
            // own untyped memory; the object id is the memory address.
            crate::object::init_reply_object_memory(base);
            if !crate::object::reply_register(base) { return None; }
            let id = base;
            (ty, id, ObjKind::Reply(id))
        }
        ObjType::SchedContext => {
            // seL4 createObject(SchedContext): sched_context_t + refill queue
            // live in the object's own untyped memory at `base`; the last 32
            // bytes of the object page hold its bookkeeping Entry record.
            let bytes = 1u64 << (user_size as u32);
            let mut e = init_entry(ObjType::SchedContext, base, 0, true);
            e.mmio_len = bytes;
            crate::object::init_sched_context_memory(base, user_size as u32);
            let ep = base + bytes - ENTRY_BYTES as u64;
            if !place_object_entry(0, e, ep) { return None; }
            let id = ep;
            (ty, id, ObjKind::SchedContext(id, user_size as u32))
        }
        ObjType::CNode => {
            // seL4 createObject(CNode): the cte_t array is the object's own
            // untyped memory (base .. base + 2^(user_size + SlotBits)); the
            // object id is that base address (no Entry-pool record).
            let mut t = crate::cap::CapTable::new();
            if !t.init_in_place(base, user_size as u8) { return None; }
            if !crate::object::cnode_register(base, t) { return None; }
            let id = base;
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
            let e = init_entry(ObjType::Tcb, base, bytes, true);
            let ep = base + crate::cap::tcb_entry_offset() as u64;
            if !place_object_entry(0, e, ep) { return None; }
            crate::object::init_tcb_object_memory(base);
            crate::object::tcb_bind_self(ep);
            // seL4 TCB_PTR_CTE_PTR: the embedded cte_t[16] array is part of the
            // global MDB; register it as a CTE table keyed by the TCB base.
            crate::object::tcb_cte_register(base);
            let id = ep;
            (ty, id, ObjKind::Tcb(id))
        }
        ObjType::Untyped => {
            // seL4 createObject(seL4_UntypedObject): an untyped is only a
            // capability (capPtr = region base, capBlockSize, capIsDevice);
            // there is no kernel-global untyped table.
            if base == 0 || (user_size as u32) >= 64 { return None; }
            let id = base;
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

/// Fast zero for untyped memory (object zeroing on retype and
/// `resetUntypedCap`). `core::ptr::write_bytes` lowers to `memset` whose
/// `rep stos` is slow under KVM, and LLVM folds plain zero loops back into
/// memset. seL4's `memzero` stays a vectorised store loop (`-ffreestanding`);
/// emit the same with SSE2 16-byte stores (x86_64) / volatile word stores.
#[inline]
pub fn fast_zero(s: u64, n: usize) {
    crate::arch::arch_syscall::fast_zero(s, n);
}

pub fn create_boot_untyped(base: u64, bytes: u64) -> Option<u64> {
    if base == 0 || bytes == 0 || bytes % pmm::FRAME_SIZE as u64 != 0 { return None; }
    crate::pmm::set_boot_untyped_range(crate::arch::va_to_pa(base), bytes);
    let id = base;
    BOOT_UNTYPED_ID.store(id, Ordering::Relaxed);
    Some(id)
}

/// Create a device untyped covering a platform MMIO window (seL4 device untyped:
/// the range is NOT RAM, never zeroed, never returned to the PMM; only Frames may
/// be retyped from it).
pub fn create_device_untyped(base: u64, bytes: u64) -> Option<u64> {
    let pa = crate::arch::va_to_pa(base);
    if base == 0 || bytes == 0 || !bytes.is_power_of_two() || pa & (bytes - 1) != 0 { return None; }
    if bytes < pmm::FRAME_SIZE as u64 { return None; }
    Some(base)
}

pub fn boot_untyped_id() -> u64 { BOOT_UNTYPED_ID.load(Ordering::Relaxed) }

pub const FRAME_SIZE_SMALL: u64 = 4096;
pub const FRAME_SIZE_LARGE: u64 = 0x20_0000;
pub const FRAME_SIZE_HUGE: u64 = 0x4000_0000;

/// seL4 frame capability size field (0=4K, 1=large, 2=huge) for a retype type.
pub fn frame_cap_size_index(new_type: u64) -> u8 {
    crate::arch::arch_syscall::frame_cap_size_index(new_type)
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

