//! ktest: invalid-input robustness sweep (P8.33): bad capability slots, bad
//! invocation labels, malformed message lengths and truncated messages must
//! return seL4 error codes, never panic or corrupt kernel state.

use crate::*;

pub(crate) unsafe fn run() {
    let ut = boot_untyped();
    let ep = make_endpoint();
    check(!is_err(ep), "robust_ep");
    let tcb = make_tcb();
    check(!is_err(tcb), "robust_tcb");

    // Bad invocation labels on a valid capability -> IllegalOperation.
    // (Endpoints are excluded: in seL4 any endpoint invocation is a
    // blocking Send regardless of the label.)
    let _ep = ep;
    let r = invoke0(tcb, 300);
    check(r == SE_ILLEGAL_OPERATION, "robust_bad_label_tcb");
    let r = invoke0(ut, 400);
    check(r == SE_ILLEGAL_OPERATION, "robust_bad_label_untyped");
    let r = invoke0(SELF_VSPACE, 500);
    check(r == SE_ILLEGAL_OPERATION, "robust_bad_label_vspace");

    // Truncated invocations (empty message) on objects that require args.
    let r = invoke0(ut, INV_UNTYPEDRETYPE);
    check(r == SE_TRUNCATED_MESSAGE, "robust_trunc_untyped");
    let r = invoke0(tcb, INV_TCBCONFIGURE);
    check(r == SE_TRUNCATED_MESSAGE, "robust_trunc_tcbconfigure");

    // Retype with count 0 / huge count / invalid node depth / invalid object
    // type must be pure errors.
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, 6000, 0], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "robust_retype_count0");
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, 6000, 1 << 20], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "robust_retype_hugetcount");
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 1, 0, 6000, 1], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "robust_retype_depth");
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[0xffff, 4, 0, 0, 6000, 1], &[SELF_CNODE]);
    check(r == SE_INVALID_ARGUMENT, "robust_retype_badtype");
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, 6001, 99999], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "robust_retype_out_of_cnode");

    // Bad destination slot (outside root CNode) -> RangeError or DeleteFirst.
    let sm = 0x7fff_ffffu64;
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, sm, 1], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR || r == SE_DELETE_FIRST, "robust_retype_badslot");

    // CNode_Mint with bad source slot -> FailedLookup / InvalidCapability.
    // seL4 CNode_Mint: [dest_index, dest_depth, src_index, src_depth, rights,
    // badge] with extra cap 0 = source CNode.
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[6002, ROOT_DEPTH, 0x3ff, ROOT_DEPTH, 0, 0], &[SELF_CNODE]);
    check(r == SE_FAILED_LOOKUP || r == SE_INVALID_CAPABILITY, "robust_mint_bad_src");

    // TCB configure with a bad CNode slot -> InvalidCapability/FailedLookup.
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, 0], &[0x3ff, SELF_VSPACE, 0]);
    check(r == SE_ILLEGAL_OPERATION || r == SE_FAILED_LOOKUP || r == SE_INVALID_CAPABILITY, "robust_tcb_bad_cnode");

    // Page_Map on an empty Frame slot -> InvalidCapability / FailedLookup.
    let r = invoke_caps(SELF_VSPACE, page_map_label(), &[0x40_0000, 0, 0, 0], &[0x3ff]);
    check(r == SE_INVALID_CAPABILITY || r == SE_FAILED_LOOKUP || r == SE_ILLEGAL_OPERATION, "robust_pagemap_bad_frame");

    // Untyped_Retype with an empty source slot -> InvalidCapability.
    let r = invoke_caps(SELF_CNODE, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, 6003, 1], &[0x3ff]);
    check(r == SE_INVALID_CAPABILITY || r == SE_FAILED_LOOKUP || r == SE_ILLEGAL_OPERATION, "robust_retype_bad_ut");
}
