//! ktest: capabilities / CNode / CSpace (seL4 semantics).

use crate::*;

pub(crate) unsafe fn run() {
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

    // seL4 finaliseCap(Untyped): deleting the last cap to an untyped revokes
    // every derived capability and child object carved from it. Create a fresh
    // child untyped, copy its cap (so deleting one is not final), retype an
    // endpoint, delete both untyped caps: the endpoint cap must be gone.
    if !is_err(child) {
        let child2 = retype(parent, OT_UNTYPED, 16, 1);
        check(!is_err(child2), "cap_untyped_final_child");
        if !is_err(child2) {
            let c2copy = cap_copy(child2, ALL_RIGHTS);
            check(!is_err(c2copy), "cap_untyped_final_copy");
            let e3 = retype(child2, OT_ENDPOINT, 4, 1);
            check(!is_err(e3), "cap_untyped_final_endpoint");
            // Delete the copy first: not the last cap, so the endpoint survives.
            let r = cap_delete(c2copy);
            check(r == 0, "cap_untyped_final_delete_copy");
            let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, e3, 0, [0; 4], 0, 0).cap;
            check(ct == 4, "cap_untyped_final_endpoint_alive");
            // Delete the last untyped cap: children revoked, endpoint slot empty.
            let r = cap_delete(child2);
            check(r == 0, "cap_untyped_final_delete");
            let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, e3, 0, [0; 4], 0, 0).cap;
            check(ct == 0, "cap_untyped_final_endpoint_revoked");
        }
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
}
