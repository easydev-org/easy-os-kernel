//! ktest sections: errno.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    let me = sys0(SYS_SELF);
    // 19) Structured error codes (ABI v2): every failure carries ERR_TAG in the
    // high 32 bits and a distinct error code, and a successful result is never
    // tagged (so is_err distinguishes errors from ordinary values).
    {
        // Invalid capability: invoke on an empty slot.
        let bad = invoke0(inv(0x3fff, CAP_COUNT));
        check(bad == ERR_INVALID_CAPABILITY, "errno_invalid_capability");
        // Missing capability: NOTIFY on a read-only Notification cap.
        let nf_err = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT);
        check(!is_err(nf_err), "errno_notif_create");
        let nf_err_ro = invoke1(inv(nf_err, CAP_DERIVE), R_READ);
        check(!is_err(nf_err_ro), "errno_notif_derive");
        check(sys2(SYS_NOTIFY, nf_err_ro, 1) == ERR_MISSING_CAPABILITY, "errno_missing_capability");
        // Failed lookup: bad user pointer.
        let ep_err = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_err), "errno_ep_create");
        check(sys3(SYS_SENDV, ep_err, arch::UNMAPPED_VA, 2) == ERR_FAILED_LOOKUP,
              "errno_failed_lookup");
        // Range error: batch retype count above the table bound.
        let ut_err = alloc_untyped(2);
        check(!is_err(ut_err), "errno_untyped");
        check(invoke4(inv(ut_err, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 1_000_000)
              == ERR_RANGE_ERROR, "errno_range_error");
        // Range error: batch retype past the untyped's end.
        check(invoke4(inv(ut_err, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 2)
              == ERR_RANGE_ERROR, "errno_untyped_out_of_range");
        // Invalid state: reply with no pending Call.
        check(sys1(SYS_REPLY, 0) == ERR_INVALID_STATE, "errno_invalid_state");
        // Revoked: wait_notify on a destroyed Notification aborts with ERR_REVOKED.
        let nf_ab2 = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_ab2), "errno_notif_abort_create");
        let nf_ab2_id = invoke0(inv(nf_ab2, CAP_OBJID));
        SHARED_WORD = nf_ab2_id;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tw2 = new_thread(wait_notif_thread as usize as u64);
        check(wait_blocked(tw2), "errno_notif_abort_parked");
        let c2 = invoke3(inv(nf_ab2, CAP_COPY), tw2, R_RECV, 0);
        check(!is_err(c2), "errno_notif_abort_copy");
        SHARED_WORD = c2;
        thread_unpark(tw2);
        let mut spins2 = 0u64;
        while thread_state(tw2) != TASK_BLOCKED && spins2 < 200_000 { sys0(SYS_YIELD); spins2 += 1; }
        let _ = invoke0(inv(nf_ab2, CAP_DELETE));
        spins2 = 0;
        while SHARED_BUF[7] == 0 && spins2 < 200_000 { sys0(SYS_YIELD); spins2 += 1; }
        check(SHARED_BUF[6] == ERR_REVOKED, "errno_revoked");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tw2);
        // DeleteFirst: copying into an occupied destination slot.
        let ep_e2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_e2), "errno_delete_first_ep");
        check(invoke4(inv(ep_err, CAP_COPY), me, R_SEND, 0, 250) == ERR_DELETE_FIRST,
              "errno_delete_first");
        // Alignment error: mapping a 2 MiB frame at a misaligned VA.
        let ut_al = alloc_untyped(512);
        let f2_al = invoke4(inv(ut_al, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
        check(!is_err(f2_al), "errno_align_frame");
        let vs_al = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(vs_al), "errno_align_vspace");
        check(invoke3(inv(vs_al, VSPACE_MAP), f2_al, arch::DATA_VA + FRAME_SIZE_4K, R_READ | R_WRITE)
              == ERR_ALIGNMENT_ERROR, "errno_alignment_error");
        let _ = invoke0(inv(ep_e2, CAP_DELETE));
    }

}
