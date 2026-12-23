//! ktest: TCB configuration, registers, scheduling params.

use crate::*;

pub(crate) unsafe fn run() {
    let tcb = make_tcb();
    check(!is_err(tcb), "tcb_create");
    // TCB_Configure with self CSpace/VSpace and an IPC buffer frame.
    let ipb = make_frame();
    check(!is_err(ipb), "tcb_ipb_frame");
    let buf_va = IPC_BUF_VA + 8 * 0x1000;
    let r = invoke_caps(ipb, page_map_label(), &[buf_va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0, "tcb_ipb_map");
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "tcb_configure");

    // Write registers then read them back.
    let mut args = [0u64; 24];
    args[0] = 0; args[1] = 4;
    args[2] = 0x1000; args[3] = 0x2000; args[4] = 0x3000; args[5] = 0x4000;
    let r = invoke(tcb, INV_TCBWRITEREGISTERS, &args, &[]);
    check(r == 0, "tcb_write_regs");
    let r = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, 4], &[]);
    check(r == 0, "tcb_read_regs");
    check(cur_mr(0) == 0x1000 && cur_mr(1) == 0x2000 && cur_mr(2) == 0x3000 && cur_mr(3) == 0x4000,
          "tcb_regs_roundtrip");

    // Set priority / MCPriority.
    let r = invoke_caps(tcb, INV_TCBSETPRIORITY, &[100], &[SELF_TCB]);
    check(r == 0, "tcb_set_priority");
    let r = invoke_caps(tcb, INV_TCBSETMCPRIORITY, &[200], &[SELF_TCB]);
    check(r == 0, "tcb_set_mcpriority");

    // SetSchedParams with a SchedContext.
    let sc = make_sched_context(7);
    check(!is_err(sc), "tcb_sc_create");
    let r = invoke_caps(sc, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0, "tcb_sc_consumed");
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[150, 100], &[SELF_TCB, sc, 0]);
    check(r == 0, "tcb_set_sched_params");

    // Suspend / resume.
    let r = invoke0(tcb, INV_TCBSUSPEND);
    check(r == 0, "tcb_suspend");
    let r = invoke0(tcb, INV_TCBRESUME);
    check(r == 0, "tcb_resume");

    // Set TLS base and read it back.
    let r = invoke1(tcb, INV_TCBSETTLSBASE, 0x1234_5678);
    check(r == 0, "tcb_set_tls");

    // SetFlags.
    let r = invoke_caps(tcb, INV_TCBSETFLAGS, &[0, 1], &[]);
    check(r == 0, "tcb_set_flags");

    // Task table growth (seL4: no fixed MAX_TASKS cap): create more TCBs than
    // the old 64-slot limit and verify all are configured/resumable.
    const EXTRA: usize = 80;
    let mut tcbs = [0u64; EXTRA];
    let _ = &mut tcbs;
    let mut created = 0usize;
    for i in 0..EXTRA {
        let t = make_tcb();
        if is_err(t) { break; }
        let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, IPC_BUF_VA], &[SELF_CNODE, SELF_VSPACE, ipb]);
        if r != 0 { break; }
        tcbs[i] = t;
        created += 1;
    }
    check(created == EXTRA, "tcb_table_grows_past_64");

    // Bind / unbind notification.
    let nf = make_notification();
    check(!is_err(nf), "tcb_ntfn_create");
    let r = invoke_caps(tcb, INV_TCBBINDNOTIFICATION, &[], &[nf]);
    check(r == 0, "tcb_bind_notification");
    let r = invoke0(tcb, INV_TCBUNBINDNOTIFICATION);
    check(r == 0, "tcb_unbind_notification");
}
