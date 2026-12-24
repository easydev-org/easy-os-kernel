//! ktest: MCS SchedContext boundaries (bind/unbind/yield-to/timeout endpoint).

use crate::*;

pub(crate) unsafe fn run() {
    let sc_ctrl = bi(BI_SCHEDCONTROL);

    // 1) SchedControl_ConfigureFlags boundaries.
    let sc_cfg = make_sched_context(8);
    check(!is_err(sc_cfg), "mcs_sc_cfg_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[0, 100, 0, 0, 0], &[sc_cfg]);
    check(r == SE_RANGE_ERROR, "mcs_cfg_zero_budget");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[100, 0, 0, 0, 0], &[sc_cfg]);
    check(r == SE_RANGE_ERROR, "mcs_cfg_zero_period");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[(1u64 << 41), 1u64 << 41, 0, 0, 0], &[sc_cfg]);
    check(r == SE_RANGE_ERROR, "mcs_cfg_budget_too_large");
    let ep0 = make_endpoint();
    check(!is_err(ep0), "mcs_cfg_ep_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10, 1000, 0, 0, 0], &[ep0]);
    check(r == SE_INVALID_CAPABILITY, "mcs_cfg_wrong_cap_type");
    // Sporadic SC with budget < period and extra refills (256-byte SC: 8 extra).
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10_000, 100_000, 2, 0x55, 0], &[sc_cfg]);
    check(r == 0, "mcs_cfg_sporadic_ok");

    // 2) SchedContext_Consumed call returns one MR and clears consumed.
    let r = invoke_caps(sc_cfg, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0, "mcs_sc_consumed_ok");
    check(mi_length(LAST_TAG) == 1, "mcs_sc_consumed_len1");

    // 3) YieldTo an inactive SC -> IllegalOperation.
    let sc_inactive = make_sched_context(8);
    check(!is_err(sc_inactive), "mcs_sc_inactive_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 100_000, 0, 0, 0], &[sc_inactive]);
    check(r == 0, "mcs_sc_inactive_configure");
    let r = invoke_caps(sc_inactive, INV_SCHEDCONTEXTYIELDTO, &[], &[]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_yieldto_inactive_illegal");

    // 4) Bind an SC to a TCB via TCB_SetSchedParams, then YieldTo self check.
    let tcb = make_tcb();
    check(!is_err(tcb), "mcs_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "mcs_ipb_create");
    let buf_va = IPC_BUF_VA + 11 * 0x1000;
    let r = invoke_caps(ipb, page_map_label(), &[buf_va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0, "mcs_ipb_map");
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "mcs_tcb_configure");
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[120, 100], &[SELF_TCB, sc_cfg, 0]);
    check(r == 0, "mcs_tcb_set_sched_params");
    // Double bind of the same SC -> IllegalOperation.
    let tcb2 = make_tcb();
    check(!is_err(tcb2), "mcs_tcb2_create");
    let ipb2 = make_frame();
    check(!is_err(ipb2), "mcs_ipb2_create");
    let buf_va2 = IPC_BUF_VA + 12 * 0x1000;
    let _ = invoke_caps(ipb2, page_map_label(), &[buf_va2, R_READWRITE, 0], &[SELF_VSPACE]);
    let r = invoke_caps(tcb2, INV_TCBCONFIGURE, &[0, 0, buf_va2], &[SELF_CNODE, SELF_VSPACE, ipb2]);
    check(r == 0, "mcs_tcb2_configure");
    let r = invoke_caps(tcb2, INV_TCBSETSCHEDPARAMS, &[120, 100], &[SELF_TCB, sc_cfg, 0]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_sc_double_bind_illegal");
    // YieldTo a target whose priority exceeds caller MCP -> IllegalOperation.
    // Lower SELF MCP through an authority TCB with MCP=255.
    let auth = make_tcb();
    check(!is_err(auth), "mcs_auth_tcb_create");
    let r = invoke_caps(auth, INV_TCBSETMCPRIORITY, &[255], &[SELF_TCB]);
    check(r == 0, "mcs_auth_mcp255");
    let r = invoke_caps(SELF_TCB, INV_TCBSETMCPRIORITY, &[50], &[auth]);
    check(r == 0, "mcs_self_mcp50");
    let r = invoke_caps(sc_cfg, INV_SCHEDCONTEXTYIELDTO, &[], &[]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_yieldto_mcp_illegal");
    let r = invoke_caps(SELF_TCB, INV_TCBSETMCPRIORITY, &[255], &[auth]);
    check(r == 0, "mcs_self_mcp_restore");

    // 5) Unbind of the current thread's own SC -> IllegalOperation.
    let r = invoke_caps(SELF_SC, INV_SCHEDCONTEXTUNBIND, &[], &[]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_unbind_self_sc_illegal");

    // 6) SchedContext Bind/UnbindObject with a notification.
    let sc_ntfn = make_sched_context(8);
    check(!is_err(sc_ntfn), "mcs_sc_ntfn_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 100_000, 0, 0, 0], &[sc_ntfn]);
    check(r == 0, "mcs_sc_ntfn_configure");
    let nf1 = make_notification();
    check(!is_err(nf1), "mcs_ntfn1_create");
    let nf2 = make_notification();
    check(!is_err(nf2), "mcs_ntfn2_create");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTBIND, &[], &[nf1]);
    check(r == 0, "mcs_sc_bind_ntfn");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTBIND, &[], &[nf2]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_sc_bind_second_ntfn_illegal");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTBIND, &[], &[ep0]);
    check(r == SE_INVALID_CAPABILITY, "mcs_sc_bind_bad_cap");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTUNBINDOBJECT, &[], &[nf2]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_sc_unbind_wrong_ntfn_illegal");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTUNBINDOBJECT, &[], &[nf1]);
    check(r == 0, "mcs_sc_unbind_ntfn");

    // 7) TCB_SetTimeoutEndpoint validation.
    let tcb_to = make_tcb();
    check(!is_err(tcb_to), "mcs_timeout_tcb_create");
    let frame_to = make_frame();
    check(!is_err(frame_to), "mcs_timeout_frame_create");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[frame_to]);
    check(r == SE_INVALID_CAPABILITY, "mcs_timeout_bad_cap_rejected");
    let ep_nogrant = cap_mint(ep0, R_SEND, 0);
    check(!is_err(ep_nogrant), "mcs_timeout_ep_nogrant");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[ep_nogrant]);
    check(r == SE_INVALID_CAPABILITY, "mcs_timeout_nogrant_rejected");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[ep0]);
    check(r == 0, "mcs_timeout_set_ok");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[]);
    check(r == SE_TRUNCATED_MESSAGE, "mcs_timeout_truncated");
}
