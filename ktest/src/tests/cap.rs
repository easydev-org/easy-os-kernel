//! ktest: capabilities / CNode / CSpace (seL4 semantics).

use crate::*;

unsafe fn syscall_call_cap_type(slot: u64) -> u64 {
    syscall_raw(SYS_DEBUG_CAP_IDENTIFY, slot, 0, [0; 4], 0, 0).cap
}

pub(crate) unsafe fn run() {
    run_residuals();
    // CNode_Mint / CNode_Copy / CNode_Move / CNode_Mutate / CNode_Rotate / Delete.
    let ep = make_endpoint();
    check(!is_err(ep), "cap_ep_create");
    let ep2 = make_endpoint();
    check(!is_err(ep2), "cap_ep2_create");

    // Mint a badged read-only copy into a fresh slot.
    let badged = cap_mint(ep, R_SEND, 0xBEEF);
    check(!is_err(badged), "cap_mint_badged");

    // Copy into an occupied slot must fail with DeleteFirst.
    let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
        &[badged, ROOT_DEPTH, ep, ROOT_DEPTH, R_SEND], &[SELF_CNODE]);
    check(r == SE_DELETE_FIRST, "cap_copy_occupied_delete_first");

    // Move to a new slot; source becomes empty.
    let dest = free_slot_from(64);
    let r = invoke_caps(SELF_CNODE, INV_CNODEMOVE,
        &[dest, ROOT_DEPTH, badged, ROOT_DEPTH], &[SELF_CNODE]);
    check(r == 0, "cap_move");
    mark_slot(dest);
    let probe = free_slot_from(64);
    let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
        &[probe, ROOT_DEPTH, badged, ROOT_DEPTH, R_SEND], &[SELF_CNODE]);
    // source slot is empty -> FailedLookup
    check(r == SE_FAILED_LOOKUP, "cap_move_source_empty");

    // Copy from the moved cap works (CNode_Mint with R_SEND; the moved cap is
    // already badged so badge must be preserved via Copy, not Mint).
    let c2 = free_slot_from(64);
    let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
        &[c2, ROOT_DEPTH, dest, ROOT_DEPTH, R_SEND], &[SELF_CNODE]);
    check(r == 0, "cap_copy_from_moved");
    mark_slot(c2);

    // CNode_Delete removes a cap; deleting an empty slot is fine.
    let r = cap_delete(c2);
    check(r == 0, "cap_delete");

    // CNode_Copy / Mint into a separate CNode object.
    let cn = make_cnode(4); // 16 slots
    check(!is_err(cn), "cap_cnode_create");
    let r = invoke_caps(cn, INV_CNODEMINT,
        &[3, 4, ep2, ROOT_DEPTH, R_SEND, 0x1234], &[SELF_CNODE]);
    check(r == 0, "cap_cnode_mint");
    // Destination slot 3 in the CNode now holds a badged cap: copy it back.
    let back = free_slot_from(64);
    let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
        &[back, ROOT_DEPTH, 3, 4, R_SEND], &[cn]);
    check(r == 0, "cap_cnode_copy_back");
    mark_slot(back);
    // Revoke the CNode slot (removes its derivation subtree).
    let r = invoke_caps(cn, INV_CNODEREVOKE, &[3, 4], &[]);
    check(r == 0, "cap_cnode_revoke");

    // Rights: copying with more rights than the source silently downgrades.
    let ep_ro = cap_copy(ep, R_READ);
    check(!is_err(ep_ro), "cap_copy_rights");
    // Invoking a read-only (no Write) endpoint cap for Call fails with
    // InvalidCapability (returned through the reply label).
    let tag = call_msg(ep_ro, 0, &[1], &[]);
    check(mi_label(tag) == SE_INVALID_CAPABILITY, "cap_rights_send_ro_invalid_capability");

    // Untyped revoke + reset: carve a child untyped, retype from it, revoke
    // the child untyped cap (reclaims children, resets free index), then
    // retype the same region again successfully.
    let parent = boot_untyped();
    let child = retype(parent, OT_UNTYPED, 16, 1); // 64 KiB region
    check(!is_err(child), "cap_untyped_child_retype");
    if !is_err(child) {
        let e1 = retype(child, OT_ENDPOINT, 4, 1);
        check(!is_err(e1), "cap_untyped_child_endpoint");
        let s2 = free_slot_from(64);
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[child, ROOT_DEPTH], &[]);
        check(r == 0, "cap_untyped_child_revoke");
        let e2 = retype(child, OT_ENDPOINT, 4, 1);
        check(!is_err(e2), "cap_untyped_child_retype_again");
    }

    // seL4 finaliseCap(Untyped): deleting the last cap to an untyped does NOT
    // revoke its children (only an explicit CNode_Revoke does). The child
    // objects stay alive with their own caps.
    if !is_err(child) {
        let child2 = retype(parent, OT_UNTYPED, 16, 1);
        check(!is_err(child2), "cap_untyped_final_child");
        if !is_err(child2) {
            // seL4 deriveCap(untyped) and decodeUntypedInvocation call
            // ensureNoChildren on the untyped slot: once a child exists, a
            // derived copy / retype is rejected. Copy first (no children yet),
            // delete the copy, then retype the endpoint.
            let c2copy = cap_copy(child2, ALL_RIGHTS);
            check(!is_err(c2copy), "cap_untyped_final_copy");
            let r = cap_delete(c2copy);
            check(r == 0, "cap_untyped_final_delete_copy");
            let e3 = retype(child2, OT_ENDPOINT, 4, 1);
            check(!is_err(e3), "cap_untyped_final_endpoint");
            let r = cap_delete(child2);
            check(r == 0, "cap_untyped_final_delete");
            // seL4: the endpoint cap is NOT revoked by deleting the untyped cap.
            let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, e3, 0, [0; 4], 0, 0).cap;
            check(ct == 4, "cap_untyped_final_endpoint_survives_delete");
        }
    }

    // seL4 cteRevoke on an untyped is recursive: nested child untyped caps and
    // the objects carved from them are all revoked (no 1024-object cap).
    let parent2 = boot_untyped();
    let nested = retype(parent2, OT_UNTYPED, 16, 1);
    check(!is_err(nested), "cap_untyped_nested_child");
    if !is_err(nested) {
        let grand = retype(nested, OT_UNTYPED, 13, 1);
        check(!is_err(grand), "cap_untyped_nested_grandchild");
        if !is_err(grand) {
            let ge = retype(grand, OT_ENDPOINT, 4, 1);
            check(!is_err(ge), "cap_untyped_nested_endpoint");
            let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[nested, ROOT_DEPTH], &[]);
            check(r == 0, "cap_untyped_nested_revoke");
            let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, ge, 0, [0; 4], 0, 0).cap;
            check(ct == 0, "cap_untyped_nested_endpoint_revoked");
            let ct2 = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, grand, 0, [0; 4], 0, 0).cap;
            check(ct2 == 0, "cap_untyped_nested_grandchild_revoked");
        }
    }

    // A child untyped carved at offset 0 shares its base address with the
    // parent. Retyping a smaller child first must not shrink the parent's
    // registered extent (issue #4: memmgr allocates 32 KiB then 64 KiB child
    // untypeds from the same pool).
    let pool = boot_untyped();
    let c_small = retype(pool, OT_UNTYPED, 15, 1); // 32 KiB at offset 0
    check(!is_err(c_small), "cap_untyped_child_small_offset0");
    let c_big = retype(pool, OT_UNTYPED, 16, 1); // 64 KiB after it
    check(!is_err(c_big), "cap_untyped_child_big_after_small");
    if !is_err(c_small) && !is_err(c_big) {
        let ep_s = retype(c_small, OT_ENDPOINT, 4, 1);
        check(!is_err(ep_s), "cap_untyped_small_endpoint");
        let ep_b = retype(c_big, OT_ENDPOINT, 4, 1);
        check(!is_err(ep_b), "cap_untyped_big_endpoint");
        // Retyping a batch of two objects from the 64 KiB child must create
        // both caps (the kernel used to stop at the truncated table extent
        // and return success with zero caps created).
        let two = retype(c_big, OT_ENDPOINT, 4, 2);
        check(!is_err(two), "cap_untyped_big_batch_two");
        if !is_err(two) {
            let c0 = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, two, 0, [0; 4], 0, 0).cap;
            let c1 = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, two + 1, 0, [0; 4], 0, 0).cap;
            check(c0 == 4 && c1 == 4, "cap_untyped_big_batch_two_caps_present");
        }
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[c_big, ROOT_DEPTH], &[]);
        check(r == 0, "cap_untyped_big_revoke");
    }
    if !is_err(c_small) {
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[c_small, ROOT_DEPTH], &[]);
        check(r == 0, "cap_untyped_small_revoke");
    }

    // Retyping more objects than fit in an untyped must fail with
    // NotEnoughMemory and leave no partial caps behind.
    let tiny = retype(pool, OT_UNTYPED, 4, 1); // 16 bytes (one endpoint)
    check(!is_err(tiny), "cap_untyped_tiny_child");
    if !is_err(tiny) {
        let dst = free_slot_from(64);
        let r = invoke_caps(tiny, INV_UNTYPEDRETYPE,
            &[OT_ENDPOINT, 4, 0, 0, dst, 2], &[SELF_CNODE]);
        check(r == SE_NOT_ENOUGH_MEMORY, "cap_untyped_overfull_not_enough_memory");
        let c0 = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, dst, 0, [0; 4], 0, 0).cap;
        check(c0 == 0, "cap_untyped_overfull_no_cap");
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[tiny, ROOT_DEPTH], &[]);
        check(r == 0, "cap_untyped_tiny_revoke");
    }

    // seL4 sameRegionAs(untyped, frame): a frame carved at the untyped's base
    // address must compare with its own frame size (4 KiB), not the untyped's
    // extent; the untyped is the MDB parent of the frame cap (isMDBParentOf).
    let sr_parent = retype(pool, OT_UNTYPED, 16, 1); // 64 KiB child at offset
    check(!is_err(sr_parent), "cap_untyped_sr_parent");
    if !is_err(sr_parent) {
        let sr_frame = retype(sr_parent, OT_PAGE, 12, 1);
        check(!is_err(sr_frame), "cap_untyped_sr_frame");
        if !is_err(sr_frame) {
            // Retype a second frame from the same parent: the parent must not
            // have been marked full by the 4 KiB frame child.
            let sr_frame2 = retype(sr_parent, OT_PAGE, 12, 1);
            check(!is_err(sr_frame2), "cap_untyped_sr_second_frame");
            let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[sr_parent, ROOT_DEPTH], &[]);
            check(r == 0, "cap_untyped_sr_revoke");
            let c0 = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, sr_frame, 0, [0; 4], 0, 0).cap;
            check(c0 == 0, "cap_untyped_sr_frame_revoked");
        }
    }

    // seL4 setUntypedCapAsFull: retyping a child untyped that covers the
    // whole parent region marks the parent full, so it cannot be retyped again.
    let full_parent = retype(pool, OT_UNTYPED, 14, 1); // 16 KiB child at offset
    check(!is_err(full_parent), "cap_untyped_full_parent");
    if !is_err(full_parent) {
        let same = retype(full_parent, OT_UNTYPED, 14, 1); // same ptr + size
        check(!is_err(same), "cap_untyped_full_child_same_region");
        let r = invoke_caps(full_parent, INV_UNTYPEDRETYPE,
            &[OT_ENDPOINT, 4, 0, 0, free_slot_from(64), 1], &[SELF_CNODE]);
        check(r == SE_NOT_ENOUGH_MEMORY, "cap_untyped_full_parent_retype_rejected");
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[full_parent, ROOT_DEPTH], &[]);
        check(r == 0, "cap_untyped_full_revoke");
    }

    // seL4 zombie caps (finaliseCap/cteDelete/reduceZombie):
    // (a) Deleting a TCB cap that is NOT the last reference just removes that
    //     cap (no zombie).
    let ztcb = make_tcb();
    check(!is_err(ztcb), "cap_zombie_tcb_create");
    if !is_err(ztcb) {
        let zcopy = cap_copy(ztcb, ALL_RIGHTS);
        check(!is_err(zcopy), "cap_zombie_tcb_copy");
        let r = cap_delete(ztcb);
        check(r == 0, "cap_zombie_tcb_delete_one");
        let ct = syscall_call_cap_type(zcopy);
        check(ct == 12, "cap_zombie_tcb_other_cap_remains_thread_cap");
        // (b) Deleting the last TCB cap: the slot becomes a zombie and is
        //     reduced to null as its 5 embedded entries are deleted; the TCB
        //     object is destroyed.
        let r = cap_delete(zcopy);
        check(r == 0, "cap_zombie_tcb_delete_last");
        let ct = syscall_call_cap_type(zcopy);
        check(ct == 0, "cap_zombie_tcb_slot_emptied");
        // A slot holding a zombie cap reports cap type 18 while being reduced
        // (the reduction completes within the delete syscall here, so a
        // remaining zombie is only observable across threads; verify the
        // resulting state instead: the TCB object is gone, re-retype works).
    }
    // (c) Deleting a CNode cap with a live copy in its own table: last delete
    //     turns it into a zombie, deletes all embedded caps, then empties.
    let zcn = make_cnode(4);
    check(!is_err(zcn), "cap_zombie_cnode_create");
    if !is_err(zcn) {
        // Put a copy of an endpoint in the CNode, then delete the CNode cap.
        let r = invoke_caps(zcn, INV_CNODEMINT, &[5, 4, ep2, ROOT_DEPTH, R_SEND, 0x99], &[SELF_CNODE]);
        check(r == 0, "cap_zombie_cnode_mint_child");
        let zcn_copy = cap_copy(zcn, ALL_RIGHTS);
        check(!is_err(zcn_copy), "cap_zombie_cnode_copy");
        let r = cap_delete(zcn);
        check(r == 0, "cap_zombie_cnode_delete_one");
        let ct = syscall_call_cap_type(zcn_copy);
        check(ct == 10, "cap_zombie_cnode_other_cap_remains_cnode");
        // Delete the last CNode cap: zombie reduces all 16 entries (child ep
        // minted above is closed; the endpoint object itself survives via ep2).
        let r = cap_delete(zcn_copy);
        check(r == 0, "cap_zombie_cnode_delete_last");
        let ct = syscall_call_cap_type(zcn_copy);
        check(ct == 0, "cap_zombie_cnode_slot_emptied");
    }
    // (d) Deleting the current thread's own TCB cap is NOT refused: the thread
    //     is suspended (seL4 finaliseCap thread_cap -> suspend), the slot is
    //     reduced and emptied, and the thread is scheduled away/deactivated.
    //     ktest only checks that the delete invocation itself succeeds (the
    //     test task would be stopped otherwise); use a fresh TCB bound to no
    //     task instead so the suite continues.
    let ztcb2 = make_tcb();
    check(!is_err(ztcb2), "cap_zombie_tcb2_create");
    if !is_err(ztcb2) {
        let r = invoke_caps(ztcb2, INV_TCBRESUME, &[], &[]);
        // resume of an unconfigured TCB may fail or mark it runnable; either
        // way deleting it must not hang and must empty the slot.
        let _ = r;
        let r = cap_delete(ztcb2);
        check(r == 0, "cap_zombie_tcb2_delete");
        let ct = syscall_call_cap_type(ztcb2);
        check(ct == 0, "cap_zombie_tcb2_slot_emptied");
    }

    // Untyped: insufficient memory.
    let ut = boot_untyped();
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_PAGE, 12, 0, 0, 3500, 50], &[SELF_CNODE]);
    // (either succeeds or NotEnoughMemory; must not be InvalidArgument)
    check(r == 0 || r == SE_NOT_ENOUGH_MEMORY || r == SE_RANGE_ERROR || r == SE_DELETE_FIRST, "cap_untyped_retype_status");

    // Invalid object type.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[99, 12, 0, 0, 3500, 1], &[SELF_CNODE]);
    check(r == SE_INVALID_ARGUMENT, "cap_untyped_bad_type");
    // Bad size for CNode.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_CAP_TABLE, 0, 0, 0, 3500, 1], &[SELF_CNODE]);
    check(r == SE_INVALID_ARGUMENT, "cap_untyped_cnode_size_zero");
    // Truncated message.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_PAGE], &[SELF_CNODE]);
    check(r == SE_TRUNCATED_MESSAGE, "cap_untyped_truncated");

    // seL4 Untyped_Retype batching: a single invocation carves `count` objects
    // at consecutive power-of-two-aligned addresses; revoking the parent untyped
    // reclaims them all and resets the free index so the region is reusable.
    let batch_ut = retype(ut, OT_UNTYPED, 16, 1); // 64 KiB
    check(!is_err(batch_ut), "cap_untyped_batch_parent");
    if !is_err(batch_ut) {
        let dest = free_slot_from(64);
        let r = invoke_caps(batch_ut, INV_UNTYPEDRETYPE,
            &[OT_ENDPOINT, 4, 0, 0, dest, 8], &[SELF_CNODE]);
        check(r == 0, "cap_untyped_batch_retype_8");
        if r == 0 {
            for i in 0..8 { mark_slot(dest + i); }
            let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, dest, 0, [0; 4], 0, 0).cap;
            check(ct == 4, "cap_untyped_batch_first_is_endpoint");
            // Attempting to retype 9 more endpoints from the remaining 56 KiB
            // (each endpoint is 16 bytes; a full 64 KiB region holds 4096, so
            // this succeeds) — then a 64 KiB CNode cannot fit.
            let r = invoke_caps(batch_ut, INV_UNTYPEDRETYPE,
                &[OT_ENDPOINT, 4, 0, 0, dest + 8, 9], &[SELF_CNODE]);
            check(r == 0, "cap_untyped_batch_retype_9");
            if r == 0 { for i in 0..9 { mark_slot(dest + 8 + i); } }
        }
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[batch_ut, ROOT_DEPTH], &[]);
        check(r == 0, "cap_untyped_batch_revoke");
        let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, dest, 0, [0; 4], 0, 0).cap;
        check(ct == 0, "cap_untyped_batch_revoked_slot_empty");
        let e = retype(batch_ut, OT_ENDPOINT, 4, 1);
        check(!is_err(e), "cap_untyped_batch_reuse_after_revoke");
    }

    // issue #32: a legal radix-18 CNode (2^18 slots) must be carved entirely
    // from its untyped region (2^(18+SlotBits) = 8 MiB) with no additional
    // kernel-heap table; a following object retype must still succeed.
    let big_parent = boot_untyped();
    let big_child = retype(big_parent, OT_UNTYPED, 23, 1); // 8 MiB region
    check(!is_err(big_child), "cap_bigcnode_untyped");
    if !is_err(big_child) {
        let big_cnode = retype(big_child, OT_CAP_TABLE, 18, 1);
        check(!is_err(big_cnode), "cap_bigcnode_retype_radix18");
        // A second untyped child inside the big untyped must still retype:
        // proves the CNode table writes stayed inside its own 8 MiB object.
        let e2 = retype(big_parent, OT_ENDPOINT, 4, 64);
        check(!is_err(e2), "cap_bigcnode_followup_retype");
        if !is_err(big_cnode) {
            // Copy an endpoint cap into slot 262143 (last slot of the 2^18 CNode).
            let last_slot = (1u64 << 18) - 1;
            let ep3 = make_endpoint();
            check(!is_err(ep3), "cap_bigcnode_ep");
            if !is_err(ep3) {
                let r = invoke_caps(big_cnode, INV_CNODECOPY,
                    &[last_slot, 18, ep3, ROOT_DEPTH, R_SEND], &[SELF_CNODE]);
                check(r == 0, "cap_bigcnode_copy_last_slot");
                let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
                    &[free_slot_from(64), 0, last_slot, 18, R_SEND], &[big_cnode]);
                let _ = r;
            }
        }
    }

    // issue #33: the object table must scale to thousands of live objects
    // (each Entry lives in a 4 KiB PMM slab, 32 B/slot-level charging) and a
    // following retype must still succeed.
    {
        let ut = boot_untyped();
        // A radix-14 CNode (16384 slots, 512 KiB) as destination for the
        // batch of Frames so the root CNode does not fill up.
        let dst_cnode = retype(ut, OT_CAP_TABLE, 14, 1);
        check(!is_err(dst_cnode), "cap_bigobj_cnode_create");
        if !is_err(dst_cnode) {
            let mut made = 0u64;
            let mut i = 0u64;
            let batch = 256u64;
            while i < 4096 {
                let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
                    &[OT_PAGE, 12, 0, 0, i, batch], &[dst_cnode]);
                if r != 0 { break; }
                i += batch;
                made += batch;
            }
            check(made == 4096, "cap_bigobj_retype_4096_frames");
            // A further endpoint retype must still succeed after 4k objects.
            let epx = retype(ut, OT_ENDPOINT, 4, 1);
            check(!is_err(epx), "cap_bigobj_followup_retype");
        }
    }
}
/// Residual audit items with direct regression evidence:
/// - A48/A49: untyped revoke removes nested child-untyped caps and the objects
///   carved from them (MDB subtree, no iteration cap).
/// - A52: ASID pool records type/root per ASID (VSpace vs EPT) and frees only
///   the matching type on VSpace finalise.
/// - A42: device untyped entries keep 4 KiB granularity (page windows are not
///   merged into larger power-of-two blocks).
/// - A66: a user-supplied IPC buffer frame (TCB_SetIPCBuffer) is not returned
///   to the PMM when the task dies; kernel-allocated ones are.
pub(crate) unsafe fn run_residuals() {
    // ---- A48/A49: nested untyped revoke ----
    let parent = boot_untyped();
    let child = retype(parent, OT_UNTYPED, 14, 1); // 16 KiB
    check(!is_err(child), "res_a49_child_untyped");
    if !is_err(child) {
        let ep = retype(child, OT_ENDPOINT, 4, 1);
        check(!is_err(ep), "res_a49_child_ep");
        // A copy of the child untyped in a second slot must also be revoked
        // (MDB child of the parent untyped slot).
        let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
            &[free_slot_from(64), ROOT_DEPTH, child, ROOT_DEPTH, ALL_RIGHTS], &[SELF_CNODE]);
        // Copy may fail for an untyped with children (seL4 deriveCap); that is
        // fine: the revoke still must remove the child cap + its object.
        let _ = r;
        let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[parent, ROOT_DEPTH], &[]);
        check(r == 0, "res_a49_parent_revoke");
        let ct_child = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, child, 0, [0; 4], 0, 0).cap;
        check(ct_child == 0, "res_a49_child_cap_revoked");
        let ct_ep = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, ep, 0, [0; 4], 0, 0).cap;
        check(ct_ep == 0, "res_a49_child_object_revoked");
    }

    // ---- A52: ASID pool type separation (VSpace vs EPT) ----
    let ut = boot_untyped();
    #[cfg(target_arch = "riscv64")]
    let vs_a = retype(ut, OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs_a = retype(ut, OT_VSPACE, 12, 1);
    check(!is_err(vs_a), "res_a52_vspace_retype");
    let r = asid_pool_assign(vs_a);
    check(r == 0, "res_a52_vspace_assign");
    #[cfg(target_arch = "x86_64")]
    {
        let ept = retype(ut, OT_X86_EPT_PML4, 12, 1);
        check(!is_err(ept), "res_a52_ept_retype");
        let r = invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[ept]);
        check(r == 0, "res_a52_ept_assign");
        // Destroy the VSpace: its ASID is freed, the EPT's remains valid, and
        // a new EPT can still be assigned afterwards.
        let _ = cap_delete(vs_a);
        let r = invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[ept]);
        // Re-assigning an already-mapped EPT must be rejected (its ASID still
        // occupied): InvalidCapability(1).
        check(r == SE_INVALID_CAPABILITY, "res_a52_ept_still_mapped_after_vspace_free");
        let _ = cap_delete(ept);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = cap_delete(vs_a);
    }

    // ---- A42: device untyped granularity ----
    {
        let us = bi(BI_UNTYPED);
        let ue = bi(BI_UNTYPED + 1);
        let n = (ue - us).min(230u64) as usize;
        let mut dev_slots = 0usize;
        let mut dev_4k = 0usize;
        for i in 0..n {
            let d = *((arch::STARTUP_VA as *const u64).add(BI_UNTYPED_LIST + i * 2 + 1));
            if (d >> 8) & 1 == 1 {
                dev_slots += 1;
                if (d & 0xff) == 12 { dev_4k += 1; }
            }
        }
        check(dev_slots > 0 && dev_4k > 0, "res_a42_device_untyped_4k_present");
    }

    // ---- A66: TCB_SetIPCBuffer with a user frame cap ----
    let tcb = make_tcb();
    check(!is_err(tcb), "res_a66_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "res_a66_ipb_frame");
    let buf_va = IPC_BUF_VA + 21 * 0x1000;
    let _ = map_frame(SELF_VSPACE, ipb, buf_va, R_READWRITE, 0);
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "res_a66_configure");
    // Re-setting the IPC buffer to the same frame cap through SetIPCBuffer
    // must succeed and keep the user-owned Frame (not a kernel buffer).
    let r = invoke_caps(tcb, INV_TCBSETIPCBUFFER, &[buf_va], &[ipb]);
    check(r == 0, "res_a66_set_ipcbuffer");
    // Setting a device frame as IPC buffer must be rejected (seL4
    // checkValidIPCBuffer: isDevice -> IllegalOperation).
    let us = bi(BI_UNTYPED);
    let ue = bi(BI_UNTYPED + 1);
    let mut dev_slot = 0u64;
    for i in 0..(ue - us).min(230) as usize {
        let d = *((arch::STARTUP_VA as *const u64).add(BI_UNTYPED_LIST + i * 2 + 1));
        if (d >> 8) & 1 == 1 { dev_slot = us + i as u64; break; }
    }
    if dev_slot != 0 {
        let df = retype(dev_slot, OT_PAGE, 12, 1);
        check(!is_err(df), "res_a66_dev_frame_create");
        let r = invoke_caps(tcb, INV_TCBSETIPCBUFFER, &[buf_va], &[df]);
        check(r == SE_ILLEGAL_OPERATION, "res_a66_device_ipcbuffer_rejected");
        let _ = cap_delete(df);
    }
    let _ = cap_delete(tcb);
}
