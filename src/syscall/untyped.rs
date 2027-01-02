//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;
use super::cnode::delete_slot;


// ---------------------------------------------------------------------------
// Untyped
// ---------------------------------------------------------------------------

pub(super) fn decode_untyped_invocation(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if a.label as u32 != INV_UNTYPEDRETYPE {
        return Err(SE_ILLEGAL_OPERATION);
    }
    if length < 6 || extra.n == 0 {
        return Err(SE_TRUNCATED_MESSAGE);
    }
    let new_type = get_arg(tid, 0);
    let user_obj_size = get_arg(tid, 1);
    let node_index = get_arg(tid, 2);
    let node_depth = get_arg(tid, 3);
    let node_offset = get_arg(tid, 4);
    let num_objects = get_arg(tid, 5);
    if new_type >= OT_OBJECT_TYPE_COUNT {
        error::set_invalid_argument(0);
        return Err(SE_INVALID_ARGUMENT);
    }
    // seL4 decodeUntypedInvocation checks userObjSize >= wordBits BEFORE
    // calling getObjectSize (so the object-size computation never sees an
    // out-of-range shift).
    if user_obj_size >= 64 {
        error::set_range_error(0, MAX_UNTYPED_BITS as u64);
        return Err(SE_RANGE_ERROR);
    }
    let object_size = match object::object_size_bits(new_type, user_obj_size) {
        Some(b) => b,
        None => { error::set_invalid_argument(0); return Err(SE_INVALID_ARGUMENT); }
    };
    if object_size > MAX_UNTYPED_BITS {
        error::set_range_error(0, MAX_UNTYPED_BITS as u64);
        return Err(SE_RANGE_ERROR);
    }
    if new_type == OT_CAP_TABLE && user_obj_size == 0 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }

    if new_type == OT_UNTYPED && user_obj_size < MIN_UNTYPED_BITS as u64 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if new_type == OT_SCHED_CONTEXT && user_obj_size < MIN_SCHED_CONTEXT_BITS as u64 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    // Destination CNode.
    let root_cap = extra.caps[0];
    let node_cap = if node_depth == 0 {
        root_cap
    } else {
        let s = cspace::lookup_target_slot(tid, root_cap, node_index, node_depth)?;
        s.cap(tid)
    };
    let node_id = match node_cap.kind() {
        ObjKind::CNode(id) => id,
        _ => {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(node_depth));
            return Err(SE_FAILED_LOOKUP);
        }
    };
    let node_radix = node_cap.radix() as u64;
    let node_size = 1u64 << node_radix;
    if node_offset > node_size - 1 {
        error::set_range_error(0, node_size - 1);
        return Err(SE_RANGE_ERROR);
    }
    if num_objects < 1 || num_objects > RETYPE_FAN_OUT_LIMIT {
        error::set_range_error(1, RETYPE_FAN_OUT_LIMIT);
        return Err(SE_RANGE_ERROR);
    }
    if num_objects > node_size - node_offset {
        error::set_range_error(1, node_size - node_offset);
        return Err(SE_RANGE_ERROR);
    }
    // Destination slots must all be empty.
    {
        let ct = cspace::cnode_table_ref(tid, node_id).ok_or(SE_FAILED_LOOKUP)?;
        for i in node_offset..node_offset + num_objects {
            if !ct.is_empty(i as usize) { return Err(SE_DELETE_FIRST); }
        }
    }
    let untyped_id = match cap.kind() { ObjKind::Untyped(id) => id, _ => return Err(SE_INVALID_CAPABILITY) };
    // seL4 decodeUntypedInvocation: the untyped's base is the capability's
    // capPtr and its extent is 1 << capBlockSize (no global table).
    let base = cap.untyped_ptr();
    let device = cap.is_device();
    let block_size = cap.block_size() as u32;
    let len = 1u64 << block_size;
    // seL4 decodeUntypedInvocation: ensureNoChildren on the invoking untyped
    // cap's MDB slot (no reset if derived caps exist).
    let has_children = cspace::cte_has_children(tid, slot);
    let prev_free = cap.free_index();
    let reset = !has_children;
    let free_index = if reset { 0 } else { prev_free };
    let untyped_free = (1u64 << block_size).saturating_sub(free_index);
    if (untyped_free >> object_size) < num_objects {
        error::set_not_enough_memory(untyped_free);
        return Err(SE_NOT_ENOUGH_MEMORY);
    }
    let is_frame_type = {
        #[cfg(target_arch = "x86_64")]
        { matches!(new_type, OT_X64_HUGE_PAGE | OT_X86_4K | OT_X86_LARGE_PAGE) }
        #[cfg(target_arch = "aarch64")]
        { matches!(new_type, OT_ARM_HUGE_PAGE | OT_ARM_SMALL_PAGE | OT_ARM_LARGE_PAGE) }
        #[cfg(target_arch = "riscv64")]
        { matches!(new_type, OT_RISCV_GIGA_PAGE | OT_RISCV_4K_PAGE | OT_RISCV_MEGA_PAGE) }
    };
    // seL4: a device untyped may only be retyped into frames or a child
    // untyped (seL4_UntypedObject); other kernel objects are rejected.
    if device && !is_frame_type && new_type != OT_UNTYPED {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if reset {
        // seL4 resetUntypedCap: the cap has no children, so its recorded
        // freeIndex (byte offset into the region) is the already-used prefix
        // that must be cleared before creating new objects. Device memory is
        // never written.
        if !device {
            let used = prev_free.min(len);
            if used > 0 {
                let bytes = used as usize;
                const CHUNK: usize = 64 * 1024;
                let mut off = 0usize;
                while off < bytes {
                    let n = core::cmp::min(CHUNK, bytes - off);
                    object::fast_zero(base + off as u64, n);
                    off += n;
                    if off < bytes { crate::sched::preempt_point(); }
                }
            }
        }
    }
    let obj_size_bytes = 1u64 << object_size;
    let aligned = (free_index + obj_size_bytes - 1) & !(obj_size_bytes - 1);
    let mut cur = aligned;
    let mut made = 0u64;
    for i in 0..num_objects {
        let addr = base + cur;
        if cur + obj_size_bytes > len {
            if made == 0 {
                error::set_not_enough_memory(len.saturating_sub(cur));
                return Err(SE_NOT_ENOUGH_MEMORY);
            }
            break;
        }
        // seL4 createNewObjects does NOT clear object memory: the untyped
        // memory is zero from boot, and resetUntypedCap already cleared the
        // used prefix above when the untyped had no children; when it had
        // children the new objects come from never-used memory beyond the
        // free index. Re-zeroing here was a redundant pass over every new
        // object (4 KiB frame / 1 KiB TCB) on every retype.
        let (oid, kind) = match object::retype_one(new_type, addr, user_obj_size, device) {
            Some(v) => v,
            None => {
                let left = (1u64 << block_size).saturating_sub(cur);
                error::set_not_enough_memory(left);
                return Err(SE_NOT_ENOUGH_MEMORY);
            }
        };
        // seL4 Arch_createObject(PageTable/PageDirectory/PDPT): the capability
        // type encodes the table level (x86 page_table_cap / page_directory_cap
        // / pdpt_cap); no level is stored in the object.
        let new_cap = match kind {
            #[cfg(target_arch = "x86_64")]
            ObjKind::PageTable(id) => match new_type {
                OT_X86_PAGE_TABLE => Cap::page_table(id, 3, false, 0, 0),
                OT_X86_PAGE_DIRECTORY => Cap::page_table(id, 2, false, 0, 0),
                OT_X86_PDPT => Cap::page_table(id, 1, false, 0, 0),
                _ => Cap::from_kind(kind),
            },
            _ => Cap::from_kind(kind),
        };
        let new_cap = match new_cap.cap_type() {
            crate::cap::captype::SCHED_CONTEXT => new_cap.sched_context_set_size_bits(user_obj_size as u8),
            crate::cap::captype::UNTYPED => new_cap.set_block_size_device(user_obj_size as u8, device),
            crate::cap::captype::CNODE => new_cap.set_radix_guard_size(user_obj_size as u8, 0, 0),
            crate::cap::captype::FRAME => new_cap
                .frame_set_size(object::frame_cap_size_index(new_type) as u64)
                .frame_set_is_device(device),
            _ => new_cap,
        };
        let dest = cspace::SlotRef { cnode_id: node_id, index: (node_offset + i) as usize };
        if !dest.is_empty(tid) {
            let _ = object::destroy(oid);
            return Err(SE_DELETE_FIRST);
        }
        // seL4 createNewObjects -> insertNewCap: the new object cap is an MDB
        // child of the parent untyped cap (revocation subtree).
        cspace::cte_insert_new(tid, slot, dest, new_cap);
        cur += obj_size_bytes;
        made += 1;
    }
    // Update the untyped capability's free index in the invoking slot.
    let uc = cap.set_free_index(cur);
    cspace::cte_set_cap(tid, slot, uc);
    if !has_children {
        // Register the original untyped as parent for future revocations.
        let _ = untyped_id;
    }
    complete_invocation_success(tid, a.is_call);
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    Ok(())
}
