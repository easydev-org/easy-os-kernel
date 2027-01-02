//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// ASID control / pool
// ---------------------------------------------------------------------------

pub(super) fn decode_asid_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    #[cfg(target_arch = "x86_64")]
    let label = crate::abi::arch_labels::INV_X86ASIDCONTROLMAKEPOOL;
    #[cfg(target_arch = "aarch64")]
    let label = crate::abi::arch_labels::INV_ARMASIDCONTROLMAKEPOOL;
    #[cfg(target_arch = "riscv64")]
    let label = crate::abi::arch_labels::INV_RISCVASIDCONTROLMAKEPOOL;
    if a.label as u32 != label { return Err(SE_ILLEGAL_OPERATION); }
    if length < 2 || extra.n < 2 { return Err(SE_TRUNCATED_MESSAGE); }
    let index = get_arg(tid, 0);
    let depth = get_arg(tid, 1);
    let untyped_cap = extra.caps[0];
    let root_cap = extra.caps[1];
    let (untyped_id, block_size, is_device) = match untyped_cap.kind() {
        ObjKind::Untyped(id) => (id, untyped_cap.block_size(), untyped_cap.is_device()),
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    // seL4 decodeX86ASIDControlInvocation: first find a free pool (no
    // unallocated pool -> DeleteFirst), then validate the untyped / children.
    let pool_cap = object::asid_pool_find_free_slot();
    let Some(base) = pool_cap else { return Err(SE_DELETE_FIRST); };
    if block_size as u32 != ASID_POOL_BITS || is_device {
        error::set_invalid_capability(1);
        return Err(SE_INVALID_CAPABILITY);
    }
    // seL4 ensureNoChildren only; a non-zero free_index with no children is
    // legal (it is reset when the untyped is retyped as a pool).
    let parent_slot = match extra.slots[0] { Some(s) => s, None => return Err(SE_INVALID_CAPABILITY) };
    if cspace::cte_has_children(tid, parent_slot) { return Err(SE_REVOKE_FIRST); }
    let dest = cspace::lookup_target_slot(tid, root_cap, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    // seL4 decodeASIDControlInvocation: the untyped extent is the cap's own
    // blockSize (a child untyped at offset 0 shares the parent's base).
    let (phys, len) = (untyped_cap.untyped_ptr(), 1u64 << block_size);
    if len < (1u64 << ASID_POOL_BITS) { return Err(SE_INVALID_CAPABILITY); }
    let pid = object::create_asid_pool_from_untyped(base << ASID_POOL_INDEX_BITS, phys).ok_or(SE_NOT_ENOUGH_MEMORY)?;
    object::asid_pool_register_slot(pid, base);
    // seL4 createObject(ASIDPool): the whole 4 KiB untyped becomes the pool's
    // backing store, so the untyped cap is marked full (freeIndex = max) and
    // cannot be retyped again. Write the updated cap back into its slot.
    let full_len = 1u64 << block_size;
    if let Some(uslot) = extra.slots[0] {
        let uc_full = untyped_cap.set_free_index(full_len);
        uslot.set(tid, uc_full);
    }
    let ncap = Cap::asid_pool(base, pid);
    // seL4 performASIDControlInvocation: cteInsert under the parent untyped
    // cap so the pool cap is part of its MDB derivation subtree.
    cspace::cte_insert_new(tid, parent_slot, dest, ncap);
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

pub(super) fn decode_asid_pool_invocation(a: &Args, pool_id: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    #[cfg(target_arch = "x86_64")]
    let label = crate::abi::arch_labels::INV_X86ASIDPOOLASSIGN;
    #[cfg(target_arch = "aarch64")]
    let label = crate::abi::arch_labels::INV_ARMASIDPOOLASSIGN;
    #[cfg(target_arch = "riscv64")]
    let label = crate::abi::arch_labels::INV_RISCVASIDPOOLASSIGN;
    if a.label as u32 != label { return Err(SE_ILLEGAL_OPERATION); }
    if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    let vcap = extra.caps[0];
    // seL4: the VSpace root cap must be invalid/unmapped (not yet assigned an
    // ASID). x86 also accepts an EPT PML4 cap (asid_map_ept).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let is_ept = matches!(vcap.kind(), ObjKind::EptPml4(_));
    #[cfg(target_arch = "riscv64")]
    let is_ept = false;
    let vs_id = match vcap.kind() {
        ObjKind::VSpace(id) => id,
        ObjKind::EptPml4(id) if is_ept => id,
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    if vcap.mapped() {
        error::set_invalid_capability(1);
        return Err(SE_INVALID_CAPABILITY);
    }
    // seL4: an empty ASID-table slot is FailedLookup(invalid_root); a pool cap
    // that does not match the registered pool is InvalidCapability(0).
    if !object::asid_pool_registered(pool_id) {
        let entry = object::asid_pool_base_of(pool_id)
            .map(|b| object::asid_pool_at_base(b >> crate::abi::ASID_POOL_INDEX_BITS))
            .unwrap_or(0);
        if entry != 0 {
            error::set_invalid_capability(0);
            return Err(SE_INVALID_CAPABILITY);
        }
        error::set_failed_lookup(false, error::LookupFault::invalid_root());
        return Err(SE_FAILED_LOOKUP);
    }
    // seL4 performASIDPoolInvocation: the ASID map stores the root pointer
    // (capPML4BasePtr / capVSpaceBasePtr) — a kernel pointer, not a paddr.
    let _root = if is_ept {
        vs_id
    } else {
        object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?
    };
    // First free ASID in the pool (bit 0 is never handed out: ASID 0 means invalid).
    let asid = match object::asid_pool_alloc(pool_id) { Some(a) => a, None => return Err(SE_DELETE_FIRST) };
    if is_ept {
        object::asid_map_set(asid, object::ASID_MAP_EPT, _root);
    } else {
        object::vspace_set_asid(vs_id, asid);
        object::vspace_assign_pool(_root, pool_id, asid);
        object::asid_map_set(asid, object::ASID_MAP_VSPACE, _root);
    }
    // seL4 performASIDPoolInvocation: write the updated (mapped, ASID-bearing)
    // VSpace/EPT cap back into the slot the extra cap was looked up from.
    let mut nc = vcap;
    nc = nc.set_mapped(true, if is_ept { crate::cap::MAP_EPT } else { crate::cap::MAP_VSPACE }, asid, 0);
    match extra.slots[0] {
        Some(slot) => { slot.set(tid, nc); }
        None => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}
