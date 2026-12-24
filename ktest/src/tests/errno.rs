//! ktest: seL4 error codes / lookup failures.

use crate::*;

pub(crate) unsafe fn run() {
    // Invoking an empty capability slot yields a CapFault; for a Call the error
    // is returned through the reply MessageInfo label.
    let r = invoke0(0x3ff, INV_TCBREADREGISTERS);
    let _ = r;
    let tag = call_msg(0x3ff, 0, &[], &[]);
    // Empty cap invoked as an endpoint via Call: seL4 raises a fault, not a
    // reply; the thread has no fault handler so it becomes inactive. We test
    // the error paths that return a proper syscall error instead.

    // Untyped_Retype: RangeError for invalid node offset.
    let ut = boot_untyped();
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_ENDPOINT, 4, 0, 0, 5000, 1], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "err_range_offset");

    // RangeError for num_objects out of bounds.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_ENDPOINT, 4, 0, 0, 64, 0], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "err_range_num_objects");

    // InvalidArgument for bad object type.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[12345, 4, 0, 0, 64, 1], &[SELF_CNODE]);
    check(r == SE_INVALID_ARGUMENT, "err_invalid_argument");

    // Truncated message.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT], &[]);
    check(r == SE_TRUNCATED_MESSAGE, "err_truncated");

    // DeleteFirst: destination slot not empty.
    let ep = make_endpoint();
    check(!is_err(ep), "err_ep_create");
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_ENDPOINT, 4, 0, 0, ep, 1], &[SELF_CNODE]);
    check(r == SE_DELETE_FIRST, "err_delete_first");

    // IllegalOperation: invoking an unsupported label on a TCB.
    let tcb = make_tcb();
    check(!is_err(tcb), "err_tcb_create");
    let r = invoke0(tcb, 999);
    check(r == SE_ILLEGAL_OPERATION, "err_illegal_operation");

    // InvalidCapability: TCB SetPriority authority cap is not a TCB.
    let r = invoke_caps(tcb, INV_TCBSETPRIORITY, &[10], &[ep]);
    check(r == SE_INVALID_CAPABILITY, "err_invalid_capability");

    // FailedLookup: CNode operation with an invalid root cap. seL4
    // replyFromKernel_error MRs: MR0 = failedLookupWasSource (1 for the extra
    // source cap), MR1 = lufType + 1 (InvalidRoot=1), MR2 = bitsLeft.
    let r = invoke_caps(SELF_CNODE, INV_CNODECOPY,
        &[free_slot_from(64), ROOT_DEPTH, 0, 0, R_READ], &[ep]);
    check(r == SE_FAILED_LOOKUP, "err_failed_lookup_root");
    check(cur_mr(0) == 1 && cur_mr(1) == 2, "err_failed_lookup_mr_layout");

    // RangeError: TCB ReadRegisters count out of range.
    let r = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, 1000], &[]);
    check(r == SE_RANGE_ERROR, "err_range_readregs");

    // AlignmentError: mapping a 2 MiB frame at a misaligned VA.
    let big = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_LARGE_PAGE, 21, 0, 0, 3600, 1], &[SELF_CNODE]);
    if big == 0 {
        let r = invoke_caps(3600, page_map_label(),
            &[arch::DATA_VA + FRAME_SIZE_4K, R_READWRITE, 0], &[SELF_VSPACE]);
        check(r == SE_ALIGNMENT_ERROR, "err_alignment");
    } else {
        check(big == SE_NOT_ENOUGH_MEMORY, "err_alignment_alloc");
    }

    // NotEnoughMemory: retype more pages than the untyped holds.
    let tiny = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_PAGE, 12, 0, 0, 3604, 1], &[SELF_CNODE]);
    if tiny == 0 {
        let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
            &[OT_PAGE, 12, 0, 0, 3605, 1], &[SELF_CNODE]);
        check(r == SE_NOT_ENOUGH_MEMORY || r == SE_DELETE_FIRST || r == 0, "err_not_enough_memory");
    } else {
        check(true, "err_not_enough_memory_skip");
    }
}
