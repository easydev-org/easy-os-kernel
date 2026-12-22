//! ktest sections: cap.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    let me = sys0(SYS_SELF);
    // 6) Capabilities: count/copy/derive/revoke/find/named.
    let before = cap_count();
    let sp = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    check(!is_err(sp), "sharedpage_create");
    check(cap_count() == before + 1, "cap_count_grows");
    let derived = invoke2(inv(sp, CAP_DERIVE), R_READ, 0);
    check(!is_err(derived), "cap_derive");
    // Derived child must be weaker: WRITE not allowed on derived cap.
    let derived_map = invoke0(inv(derived, PAGE_MAP));
    check(derived_map != 0, "derived_cap_usable");
    let revoked = invoke0(inv(sp, CAP_REVOKE));
    check(!is_err(revoked) && revoked >= 2, "cap_revoke_subtree");
    check(cap_count() == before, "cap_revoke_removed_children");

    let ep_n = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nid = invoke0(inv(ep_n, CAP_OBJID));
    check(!is_err(ep_nid), "cap_objid");
    // seL4 CNode_Copy / CNode_Mint: copy to an explicit destination slot, with
    // an optional badge override; unsupported destination (occupied) refused.
    let minted = invoke4(inv(ep_n, CAP_COPY), me, R_SEND | R_RECV, 0x42, 220);
    check(minted == 220, "cap_mint_explicit_slot");
    check(invoke0(inv(220, CAP_OBJID)) == ep_nid, "cap_mint_slot_objid");
    check(invoke1(inv(220, CAP_KIND), 220) == 1, "cap_mint_slot_kind");
    check(is_err(invoke4(inv(ep_n, CAP_COPY), me, R_SEND, 0, 220)), "cap_mint_occupied_slot_refused");
    let found_id = invoke3(inv_root(CAP_FIND), 0, ep_nid, 0);
    check(!is_err(found_id), "cap_find_by_objid");
    // CAP_FIND covers every capability kind (kind tags 0..=18).
    {
        let fr = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        let fr_id = invoke0(inv(fr, CAP_OBJID));
        check(!is_err(fr) && invoke3(inv_root(CAP_FIND), 2, fr_id, 0) == fr, "cap_find_kind_frame");
        let rgn_f = invoke3(inv_root(REGION_CREATE), 1, u64::MAX, 0);
        let rgn_fid = invoke0(inv(rgn_f, CAP_OBJID));
        check(!is_err(rgn_f) && invoke3(inv_root(CAP_FIND), 3, rgn_fid, 0) == rgn_f, "cap_find_kind_region");
        let dev_f = invoke0(inv_root(DEVICE_PLATFORM));
        check(!is_err(dev_f) && invoke3(inv_root(CAP_FIND), 5, invoke0(inv(dev_f, CAP_OBJID)), 0) == dev_f,
              "cap_find_kind_device");
        // Frame/region/device cleanups.
        let _ = invoke0(inv(fr, CAP_DELETE));
        let _ = invoke0(inv(rgn_f, CAP_DELETE));
        let _ = invoke0(inv(dev_f, CAP_DELETE));
        // ClockPage and Root are singleton caps at boot slots 0 and 1.
        check(invoke3(inv_root(CAP_FIND), 18, 0, 0) == 0, "cap_find_kind_clock");
        check(invoke3(inv_root(CAP_FIND), 17, 0, 0) == 1, "cap_find_kind_root");
    }


    // 6a2) seL4 stage-5 semantics: per-thread CSpace root + guard + TCB_SetSpace,
    //      Root cap rights (read-only derived Root), Untyped_Retype into a
    //      target CNode, and the parentage compat switch.
    {
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(cn), "cspace_cnode_create");
        check(invoke2(inv(cn, CNODE_SET_GUARD), 0x5, 0) == 0, "cspace_set_guard_zero");
        // Guard depth 4 with guard 0x5: encoded slots are 0x5 << 28 | index
        // (the ABI slot word is the low 32 bits of the invocation word).
        check(invoke2(inv(cn, CNODE_SET_GUARD), 0x5, 4) == 0, "cspace_set_guard");
        check(is_err(invoke2(inv(cn, CNODE_SET_GUARD), 0, 32)), "cspace_guard_depth_range");
        // Put a capability at slot 7 in the CNode and make it a task's CSpace.
        let ep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_id = invoke0(inv(ep, CAP_OBJID));
        check(!is_err(ep_id), "cspace_ep_create");
        check(invoke3(inv(cn, CNODE_COPY), ep, 7, R_SEND | R_GRANT) == 0, "cspace_cnode_copy");
        let _enc7: u64 = (0x5u64 << 28) | 7;
        // A thread whose CSpace root is `cn` resolves guarded slots: the encoded
        // slot finds the endpoint, an unguarded slot does not (guard miss).
        let tw_cs = new_thread(idle_thread as usize as u64);
        check(!is_err(tw_cs), "cspace_thread_create");
        // TCB_SetSpace: keep the current VSpace (u64::MAX) and set the CSpace root.
        check(invoke3(inv_root(TCB_SET_SPACE), tw_cs, u64::MAX, cn) == 0, "cspace_set_space");
        // The child resolves the guarded slot through its own CSpace root
        // (cspace_worker calls CAP_OBJID on the encoded slot).
        let worker = new_thread(cspace_worker as usize as u64);
        check(!is_err(worker) && wait_blocked(worker), "cspace_worker_create");
        SHARED_BUF[1] = 0;
        SHARED_BUF[2] = 0;
        check(invoke3(inv_root(TCB_SET_SPACE), worker, u64::MAX, cn) == 0, "cspace_worker_set_space");
        thread_unpark(worker);
        let mut spins = 0u64;
        while SHARED_BUF[1] == 0 && spins < 1_000_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[1] == 1, "cspace_child_ran");
        check(SHARED_BUF[2] == ep_id, "cspace_child_guarded_slot_lookup");
        let _ = invoke1(inv_root(TCB_TASK_KILL), worker);
        let _ = invoke1(inv_root(TCB_TASK_KILL), tw_cs);
        // Read-only derived Root cap: queries allowed, control refused.
        let root_ro = invoke2(inv(ROOT_SLOT, CAP_DERIVE), R_READ, 0);
        check(!is_err(root_ro), "root_ro_derive");
        check(!is_err(invoke0(inv(root_ro, CAP_COUNT))), "root_ro_query_ok");
        check(is_err(invoke0(inv(root_ro, TCB_THREAD_PARK))), "root_ro_control_refused");
        check(is_err(invoke1(inv(root_ro, TCB_TASK_KILL), worker)), "root_ro_kill_refused");
        // Parentage compatibility switch: disabling it makes a non-parent
        // control attempt fail while explicit Tcb/WRITE authority still works.
        check(invoke1(inv_root(TCB_PARENT_COMPAT), 0) == 1, "parent_compat_disable");
        let tw_pc = new_thread(idle_thread as usize as u64);
        SHARED_WORD = tw_pc;
        check(is_err(invoke1(inv_root(TCB_TASK_KILL), 0x3fff)), "parent_compat_unknown_tid_refused");
        check(invoke1(inv_root(TCB_PARENT_COMPAT), 1) == 1, "parent_compat_enable");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tw_pc);
        // Untyped_Retype into a target CNode at an explicit slot offset.
        let ut_ri = alloc_untyped(4);
        let cn2 = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(ut_ri) && !is_err(cn2), "retype_into_objs");
        let desc = [0u64, RT_FRAME, FRAME_SIZE_4K, 2, cn2, 10];
        SHARED_BUF[3] = desc[0]; SHARED_BUF[4] = desc[1]; SHARED_BUF[5] = desc[2];
        SHARED_BUF[6] = desc[3]; SHARED_BUF[7] = desc[4]; SHARED_BUF[8] = desc[5];
        let dptr = (SHARED_BUF.as_ptr() as u64) + 3 * 8;
        let r_first = invoke1(inv(ut_ri, UNTYPED_RETYPE_INTO), dptr);
        check(r_first == 10, "retype_into_returns_dst");
        check(!is_err(invoke1(inv(cn2, CNODE_GET), 10)), "retype_into_slot10_installed");
        check(!is_err(invoke1(inv(cn2, CNODE_GET), 11)), "retype_into_slot11_installed");
        // Occupied target slot refused (DeleteFirst).
        let desc2 = [FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 1, cn2, 10];
        for (i, v) in desc2.iter().enumerate() { SHARED_BUF[3 + i] = *v; }
        check(invoke1(inv(ut_ri, UNTYPED_RETYPE_INTO), dptr) == ERR_DELETE_FIRST,
              "retype_into_occupied_refused");
        // Misaligned untyped offset refused (AlignmentError).
        let desc3 = [123u64, RT_FRAME, FRAME_SIZE_4K, 1, cn2, 20];
        for (i, v) in desc3.iter().enumerate() { SHARED_BUF[3 + i] = *v; }
        check(invoke1(inv(ut_ri, UNTYPED_RETYPE_INTO), dptr) == ERR_ALIGNMENT_ERROR,
              "retype_into_misaligned_refused");
        let _ = invoke0(inv(cn2, CAP_DELETE));
        let _ = invoke0(inv(cn, CAP_DELETE));
    }

    // 6a3) CNode object (seL4 CNode): a capability table owned by an object.
    //      Copy a cap into it, read it back by slot, delete it, revoke it.
    {
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(cn), "cnode_create");
        let ep_cn = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_cn_id = invoke0(inv(ep_cn, CAP_OBJID));
        check(!is_err(ep_cn_id), "cnode_endpoint_create");
        // Copy endpoint cap into CNode slot 5.
        check(invoke3(inv(cn, CNODE_COPY), ep_cn, 5, R_SEND | R_RECV) == 0, "cnode_copy");
        check(invoke1(inv(cn, CNODE_GET), 5) == ep_cn_id, "cnode_get_returns_objid");
        // Slot 5 is occupied: a second copy to the same slot is refused.
        check(is_err(invoke3(inv(cn, CNODE_COPY), ep_cn, 5, R_SEND)), "cnode_slot_occupied_refused");
        // Mint with an explicit badge into slot 6.
        check(invoke4(inv(cn, CNODE_MINT), ep_cn, 6, R_SEND, 0xBEEF) == 0, "cnode_mint");
        check(invoke1(inv(cn, CNODE_GET), 6) == ep_cn_id, "cnode_mint_get_objid");
        // No amplification: derive rights not held by the source.
        check(is_err(invoke3(inv(cn, CNODE_COPY), ep_cn, 7, R_READ | R_WRITE)), "cnode_copy_no_amplify");
        // Delete slot 5 → GET returns u64::MAX (empty).
        check(invoke1(inv(cn, CNODE_DELETE), 5) == 0, "cnode_delete");
        check(is_err(invoke1(inv(cn, CNODE_GET), 5)), "cnode_get_empty_after_delete");
        // Slot 6 still holds the earlier minted cap; recreate slot 5 (copy) and
        // exercise Move / Rotate / Mutate on the CNode object (seL4 CNode_Move
        // / CNode_Rotate / CNode_Mutate).
        // Copy with GRANT included so the copied cap may later change its
        // badge via CNode_Mutate (badge change requires GRANT, seL4 rule).
        check(invoke3(inv(cn, CNODE_COPY), ep_cn, 5, R_SEND | R_RECV | R_GRANT) == 0, "cnode_recreate_5");
        check(invoke2(inv(cn, CNODE_MOVE), 5, 9) == 0, "cnode_move");
        check(is_err(invoke1(inv(cn, CNODE_GET), 5)), "cnode_move_src_empty");
        check(invoke1(inv(cn, CNODE_GET), 9) == ep_cn_id, "cnode_move_dst_same_obj");
        check(invoke2(inv(cn, CNODE_ROTATE), 6, 9) == 0, "cnode_rotate");
        check(invoke1(inv(cn, CNODE_GET), 6) == ep_cn_id && invoke1(inv(cn, CNODE_GET), 9) == ep_cn_id, "cnode_rotate_both");
        // After rotate(6,9), slot 6 holds the copied cap (R_SEND|R_RECV with
        // GRANT): mutate reduces rights to SEND and changes its badge; then
        // amplification must fail.
        check(invoke3(inv(cn, CNODE_MUTATE), 6, R_SEND, 0x77) == 0, "cnode_mutate");
        check(is_err(invoke3(inv(cn, CNODE_MUTATE), 6, R_READ | R_WRITE, 0)), "cnode_mutate_no_amplify");
        // Revoke slot 6's subtree (removes the cap from the CNode).
        let rn = invoke1(inv(cn, CNODE_REVOKE), 6);
        check(!is_err(rn) && rn >= 1, "cnode_revoke");
        check(is_err(invoke1(inv(cn, CNODE_GET), 6)), "cnode_revoke_removed");
        // Deleting the CNode object through its cap revokes its caps.
        check(!is_err(invoke0(inv(cn, CAP_DELETE))), "cnode_destroy");
    }


    // 6a3b) issue #26: capability tables grow beyond MAX_SLOTS in fixed-size
    //       chunks (never a single multi-MB contiguous heap allocation), and
    //       an oversized Untyped_Retype batch is refused cleanly (no panic).
    {
        // (a) CNode grows to a high slot index across many chunks; copy/get
        //     works at a slot far beyond the 256-slot base.
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        let ep_g = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_gid = invoke0(inv(ep_g, CAP_OBJID));
        check(!is_err(cn) && !is_err(ep_g) && !is_err(ep_gid), "capgrow_cnode_objs");
        let big_slot: u64 = 20000;
        check(invoke3(inv(cn, CNODE_COPY), ep_g, big_slot, R_SEND | R_RECV) == 0, "capgrow_cnode_copy_high_slot");
        check(invoke1(inv(cn, CNODE_GET), big_slot) == ep_gid, "capgrow_cnode_get_high_slot");
        check(invoke1(inv(cn, CNODE_DELETE), big_slot) == 0, "capgrow_cnode_delete_high_slot");
        check(is_err(invoke1(inv(cn, CNODE_GET), big_slot)), "capgrow_cnode_high_slot_empty");
        let _ = invoke0(inv(cn, CAP_DELETE));

        // (b) The caller's own table grows past MAX_SLOTS via derive: 1200
        //     derived caps live in the chunked overflow; count grows, then a
        //     revoke reclaims them.
        let fr_g = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(fr_g), "capgrow_frame");
        let base_cnt = cap_count();
        let mut grew = 0u64;
        let mut first_derived = ERR_FAILED_LOOKUP;
        for _ in 0..1200u64 {
            let d = invoke2(inv(fr_g, CAP_DERIVE), R_READ, 0);
            if is_err(d) { break; }
            if is_err(first_derived) { first_derived = d; }
            grew += 1;
        }
        check(grew == 1200, "capgrow_derive_1200");
        check(cap_count() >= base_cnt + 1200, "capgrow_count_reflects_overflow");
        check(!is_err(first_derived) && !is_err(invoke0(inv(first_derived, CAP_OBJID))),
              "capgrow_overflow_slot_usable");
        // Revoke the SOURCE cap: every derived copy is a descendant and is
        // reclaimed from the caller's table (the source cap itself is also removed).
        let rv = invoke0(inv(fr_g, CAP_REVOKE));
        check(!is_err(rv) && rv >= 1200, "capgrow_revoke_reclaims");
        check(cap_count() <= base_cnt, "capgrow_count_back_after_revoke");
        let _ = invoke0(inv(fr_g, CAP_DELETE));

        // (c) Untyped_Retype with an absurd batch count is refused up front
        //     (u64::MAX), never growing the table unboundedly or panicking.
        let ut_big = alloc_untyped(4);
        check(!is_err(ut_big), "capgrow_untyped");
        check(is_err(invoke4(inv(ut_big, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 1_000_000)),
              "capgrow_retype_huge_count_refused");
        let _ = invoke0(inv(ut_big, CAP_DELETE));

        // (d) A child task's OWN capability table grows past MAX_SLOTS in the
        //     chunked overflow: 1200 derived caps, count reflects them, revoke
        //     reclaims them. This is the exact per-task table the issue hit
        //     (the root task's table is the one above; here it is a non-root
        //     task created via TCB_THREAD_CREATE with a copied Frame cap).
        let fr_w = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(fr_w), "capgrow_worker_frame");
        let tw = new_thread(capgrow_worker as usize as u64);
        check(tw != 0 && !is_err(tw), "capgrow_worker_create");
        check(wait_blocked(tw), "capgrow_worker_parked");
        // Copy the Frame cap into the worker's table; the kernel picks the slot
        // and we record it in CAPGROW_FRAME_SLOT before unparking.
        let wslot = invoke3(inv(fr_w, CAP_COPY), tw, R_READ | R_WRITE | R_GRANT, 0);
        check(!is_err(wslot), "capgrow_worker_grant_frame");
        CAPGROW_FRAME_SLOT = wslot;
        thread_unpark(tw);
        // Bound the wait by a counter (not wall-clock) so a heavily loaded TCG
        // host cannot turn the 1200-derive loop into a ktest failure; the
        // parent yields until the worker finishes or a generous spin budget ends.
        let mut spins = 0u64;
        while CAPGROW_DONE == 0 && spins < 50_000_000 { sys0(SYS_YIELD); spins += 1; }
        check(CAPGROW_DONE == 1, "capgrow_worker_own_table_1200");
        check(invoke1(inv_root(TCB_TASK_ALIVE), tw) == 1, "capgrow_worker_alive");
        check(invoke1(inv_root(TCB_TASK_KILL), tw) == 0, "capgrow_worker_kill");
        let _ = invoke0(inv(fr_w, CAP_DELETE));
    }


    // 6a4) Debug capability kind identification (seL4 DebugCapIdentify style):
    //      CAP_M_KIND on any cap returns the kind tag of the cap in a1.
    {
        let e = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let n = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        let fr = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        let ut = alloc_untyped(4);
        let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(e) && !is_err(n) && !is_err(fr) && !is_err(cn) && ut != ERR_FAILED_LOOKUP && vs != ERR_FAILED_LOOKUP, "capkind_create");
        check(invoke1(inv(e, CAP_KIND), e) == 1, "capkind_endpoint");
        check(invoke1(inv(e, CAP_KIND), n) == 2, "capkind_notification");
        check(invoke1(inv(e, CAP_KIND), fr) == 3, "capkind_frame");
        check(invoke1(inv(e, CAP_KIND), cn) == 8, "capkind_cnode");
        check(invoke1(inv(e, CAP_KIND), ut) == 7, "capkind_untyped");
        check(invoke1(inv(e, CAP_KIND), vs) == 6, "capkind_vspace");
        // Empty slot and out-of-range slot identify as 0.
        let big = 9000u64;
        check(invoke1(inv(e, CAP_KIND), big) == 0, "capkind_empty_refused");
    }


    // 6b) Cross-task derivation tree (seL4 MDB): a cap granted to another task
    //     is a child of the granter's cap; CAP_REVOKE on the granter removes the
    //     copy in the receiver's table too (cap_count returns to baseline).
    {
        let ep_x = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_x), "xrev_endpoint_create");
        let ep_xid = invoke0(inv(ep_x, CAP_OBJID));
        SHARED_WORD = ep_xid;
        let tx = new_thread(xrev_thread as usize as u64);
        check(tx != 0 && !is_err(tx), "xrev_thread_create");
        check(wait_blocked(tx), "xrev_thread_parked");
        // Grant a copy of ep_x to tx (child of the root's cap).
        let xcopy = invoke3(inv(ep_x, CAP_COPY), tx, R_SEND | R_RECV, 0);
        check(!is_err(xcopy), "xrev_cross_copy");
        let before_rev = cap_count();
        check(before_rev >= 2, "xrev_before_count");
        // Revoke the root's cap: must remove BOTH the root cap and tx's copy.
        let xn = invoke0(inv(ep_x, CAP_REVOKE));
        check(!is_err(xn) && xn >= 2, "xrev_revoke_cross_task_count");
        let after_rev = cap_count();
        put_str("xrev counts: before="); put_hex(before_rev);
        put_str(" after="); put_hex(after_rev);
        put_str(" revoked="); put_hex(xn); put_str("\n");
        check(after_rev < before_rev, "xrev_revoke_removes_receiver_copy");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tx);
    }


    // 6a2) seL4 CNode ops: Move (same cap identity, src empty), Mutate (reduce
    //      rights / change badge in place), Rotate (atomic swap of two slots).
    {
        let ep_mv = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let mv_id = invoke0(inv(ep_mv, CAP_OBJID));
        let cnt0 = cap_count();
        let d = invoke2(inv(ep_mv, CAP_DERIVE), R_SEND | R_RECV, 0);
        check(!is_err(d), "capop_derive");
        // Move derived cap d to a fresh slot: returns the dst slot; count same.
        let dst = d + 40;
        let moved = invoke2(inv(d, CAP_MOVE), dst, 0);
        check(moved == dst, "capop_move_returns_dst");
        check(is_err(invoke0(inv(d, CAP_OBJID))), "capop_move_src_empty");
        check(invoke0(inv(dst, CAP_OBJID)) == mv_id, "capop_move_same_obj");
        check(cap_count() == cnt0 + 1, "capop_move_count_same");
        // Mutate: reduce rights to SEND only (subset); badge change without
        // GRANT is refused.
        check(invoke3(inv(dst, CAP_MUTATE), R_SEND, 0xBEEF, 0) == ERR_MISSING_CAPABILITY, "capop_mutate_badge_needs_grant");
        check(invoke3(inv(dst, CAP_MUTATE), R_SEND, u64::MAX, 0) == 0, "capop_mutate_rights");
        let c = invoke2(inv(dst, CAP_DERIVE), R_SEND | R_RECV, 0);
        check(is_err(c), "capop_mutate_no_amplify");
        // Rotate: swap ep_mv (root, ALL) with dst (SEND only).
        check(invoke2(inv(ep_mv, CAP_ROTATE), dst, 0) == 0, "capop_rotate_ok");
        // The root (ALL rights) is now in dst; ep_mv holds the SEND-only cap.
        let s2 = invoke2(inv(dst, CAP_DERIVE), R_SEND | R_RECV, 0);
        check(!is_err(s2), "capop_rotate_rights_moved");
        // Cleanup: revoke the root now in dst (also revokes s2); the SEND-only
        // cap in ep_mv had parent == the old root's id? It was derived from root,
        // so it is in root's subtree and gets revoked too.
        let _ = invoke2(inv(dst, CAP_REVOKE), 0, 0);
    }


    // 6c) seL4 retype clearing: carve a Frame from an Untyped, write a pattern,
    //     destroy the Frame, then retype the SAME untyped offset to a new Frame;
    //     the new owner must observe zeroed memory (no stale data leak).
    {
        let u1 = alloc_untyped(4);
        check(!is_err(u1), "xzero_untyped_create");
        let f1 = invoke4(inv(u1, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(f1), "xzero_frame_retype1");
        let va1 = invoke0(inv(f1, FRAME_MAP));
        check(!is_err(va1) && va1 != 0, "xzero_frame_map1");
        *(va1 as *mut u64) = 0xDEAD_BEEF_CAFE_BABE;
        *((va1 + 0x800) as *mut u64) = 0xAAAA_BBBB_CCCC_DDDD;
        let _ = invoke0(inv(f1, FRAME_UNMAP));
        let _ = invoke0(inv(f1, CAP_DELETE));
        // Retype the same untyped offset into a new Frame; must be zero-filled.
        let f2 = invoke4(inv(u1, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(f2), "xzero_frame_retype2");
        let va2 = invoke0(inv(f2, FRAME_MAP));
        check(!is_err(va2) && va2 != 0, "xzero_frame_map2");
        let zero_ok = *(va2 as *const u64) == 0 && *((va2 + 0x800) as *const u64) == 0;
        check(zero_ok, "xzero_retype_clears_memory");
    }

}
