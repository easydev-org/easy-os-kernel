//! ktest: targeted regression checks for audit §5.2 items
//! (D13, D15, D16, D37, D40, D42, D44, D45) that were previously untested.

use crate::*;

pub(crate) unsafe fn run() {
    // ---- D13: SchedContext_Consumed must not add an extra tick ----
    // An unbound SC has no ticks charged; both calls must return MR0 == 0.
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let sc = make_sched_context(8);
    check(!is_err(sc), "audit_d13_sc_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 100_000, 0, 0, 0], &[sc]);
    check(r == 0, "audit_d13_sc_configure");
    let r = invoke_caps(sc, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0 && cur_mr(0) == 0, "audit_d13_consumed_zero_first");
    let r = invoke_caps(sc, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0 && cur_mr(0) == 0, "audit_d13_consumed_zero_second");

    // ---- D15/D16: SetTLSBase (SYS -33) canonical validation ----
    let tls_ok = 0x0000_0000_1234_5000u64;
    let o = syscall_raw(SYS_SET_TLS_BASE, tls_ok, 0, [0; 4], 0, 0);
    check(o.info == 0, "audit_d15_tls_valid_ok");
    #[cfg(target_arch = "x86_64")]
    {
        // Non-canonical TLS base: arch syscall error, label InvalidArgument (1),
        // MR0 = invalidArgumentNumber 0.
        let o = syscall_raw(SYS_SET_TLS_BASE, 0x8000_0000_0000_0000u64, 0, [0; 4], 0, 0);
        check(mi_label(o.info) == SE_INVALID_ARGUMENT, "audit_d15_tls_noncanonical_label");
        check(o.mr[0] == 0, "audit_d15_tls_noncanonical_mr0");
        // Non-canonical FaultIP and masked FLAGS via TCB_WriteRegisters.
        let tcb = make_tcb();
        check(!is_err(tcb), "audit_d16_tcb_create");
        let mut args = [0u64; 24];
        args[0] = 0; args[1] = 3;
        args[2] = 0x8000_0000_0000_0000u64; // non-canonical RIP -> sanitised to 0
        args[3] = 0x2000_0000_0000_0000u64; // non-canonical RSP (not sanitised)
        args[4] = 0xffff_ffff_ffff_ffffu64; // FLAGS with every bit set
        let r = invoke(tcb, INV_TCBWRITEREGISTERS, &args, &[]);
        check(r == 0, "audit_d16_write_regs");
        let r = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, 3], &[]);
        check(r == 0, "audit_d16_read_regs");
        check(cur_mr(0) == 0, "audit_d16_noncanonical_faultip_zero");
        let fl = cur_mr(2);
        check(fl & 0x100 == 0 && fl & 0x200 != 0 && fl & 0x28 == 0 && fl & 0x2 != 0
              && fl & !0xfff == 0, "audit_d16_flags_masked_to_user_default");
    }

    // ---- D42: CNode_Revoke finalises objects whose last cap was revoked ----
    let ut = boot_untyped();
    let ep = retype(ut, OT_ENDPOINT, 4, 1);
    check(!is_err(ep), "audit_d42_ep_create");
    let cp = cap_copy(ep, ALL_RIGHTS);
    check(!is_err(cp), "audit_d42_ep_copy");
    let r = cap_revoke(ep);
    check(r == 0, "audit_d42_revoke");
    // The derived copy was removed by the revoke.
    let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, cp, 0, [0; 4], 0, 0).cap;
    check(ct == 0, "audit_d42_derived_cap_revoked");

    // ---- D44: untyped revoke only touches the derivation subtree ----
    let parent = boot_untyped();
    let child_a = retype(parent, OT_UNTYPED, 14, 1); // 16 KiB
    check(!is_err(child_a), "audit_d44_child_a");
    let ep_a = retype(child_a, OT_ENDPOINT, 4, 1);
    check(!is_err(ep_a), "audit_d44_ep_a");
    // A sibling object allocated from the parent in a separate region: retype a
    // frame from the child *before* its revoke as a witness of child subtree,
    // and a frame from another child untyped as the sibling that must survive.
    let child_b = retype(parent, OT_UNTYPED, 14, 1);
    check(!is_err(child_b), "audit_d44_child_b");
    let ep_b = retype(child_b, OT_ENDPOINT, 4, 1);
    check(!is_err(ep_b), "audit_d44_ep_b");
    let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[child_a, ROOT_DEPTH], &[]);
    check(r == 0, "audit_d44_revoke_child_a");
    let ct_a = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, ep_a, 0, [0; 4], 0, 0).cap;
    check(ct_a == 0, "audit_d44_child_a_endpoint_revoked");
    let ct_b = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, ep_b, 0, [0; 4], 0, 0).cap;
    check(ct_b != 0, "audit_d44_sibling_survives");

    // ---- D45: destroying a notification unbinds its SC ----
    let sc_n = make_sched_context(8);
    check(!is_err(sc_n), "audit_d45_sc_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 100_000, 0, 0, 0], &[sc_n]);
    check(r == 0, "audit_d45_sc_configure");
    let nf1 = make_notification();
    check(!is_err(nf1), "audit_d45_ntfn1_create");
    let r = invoke_caps(sc_n, INV_SCHEDCONTEXTBIND, &[], &[nf1]);
    check(r == 0, "audit_d45_sc_bind_ntfn1");
    let r = cap_delete(nf1);
    check(r == 0, "audit_d45_delete_ntfn1");
    // SC side must be unbound: binding a second notification now succeeds.
    let nf2 = make_notification();
    check(!is_err(nf2), "audit_d45_ntfn2_create");
    let r = invoke_caps(sc_n, INV_SCHEDCONTEXTBIND, &[], &[nf2]);
    check(r == 0, "audit_d45_sc_bind_ntfn2_after_destroy");
    let r = invoke_caps(sc_n, INV_SCHEDCONTEXTUNBINDOBJECT, &[], &[nf2]);
    check(r == 0, "audit_d45_sc_unbind_ntfn2");

    // ---- D40: fields set before Configure survive task creation ----
    // Bind a notification to a fresh TCB before it has any task mirror; then
    // Configure must create the task without losing the binding (Unbind works).
    let tcb = make_tcb();
    check(!is_err(tcb), "audit_d40_tcb_create");
    let nf = make_notification();
    check(!is_err(nf), "audit_d40_ntfn_create");
    let r = invoke_caps(tcb, INV_TCBBINDNOTIFICATION, &[], &[nf]);
    check(r == 0, "audit_d40_bind_before_configure");
    let ipb = make_frame();
    check(!is_err(ipb), "audit_d40_ipb_create");
    let buf_va = IPC_BUF_VA + 13 * 0x1000;
    let _ = invoke_caps(ipb, page_map_label(), &[buf_va, R_READWRITE, 0], &[SELF_VSPACE]);
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "audit_d40_configure");
    let r = invoke0(tcb, INV_TCBUNBINDNOTIFICATION);
    check(r == 0, "audit_d40_unbind_after_configure");

    // ---- D37: IRQ handler object owns the IRQ active state ----
    let d1 = free_slot_from(64);
    #[cfg(target_arch = "x86_64")]
    let r = invoke_caps(IRQCONTROL_SLOT, 63, &[d1, ROOT_DEPTH, 0, 4, 1, 0, 5], &[SELF_CNODE]);
    #[cfg(target_arch = "aarch64")]
    let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER, &[51, 1, d1, ROOT_DEPTH], &[SELF_CNODE]);
    #[cfg(target_arch = "riscv64")]
    let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER, &[51, 1, d1, ROOT_DEPTH], &[SELF_CNODE]);
    check(r == 0, "audit_d37_irq_issue");
    if r == 0 {
        mark_slot(d1);
        // Issue the same IRQ again -> already active (RevokeFirst).
        let d2 = free_slot_from(64);
        #[cfg(target_arch = "x86_64")]
        let r = invoke_caps(IRQCONTROL_SLOT, 63, &[d2, ROOT_DEPTH, 0, 4, 1, 0, 5], &[SELF_CNODE]);
        #[cfg(target_arch = "aarch64")]
        let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER, &[51, 1, d2, ROOT_DEPTH], &[SELF_CNODE]);
        #[cfg(target_arch = "riscv64")]
        let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER, &[51, 1, d2, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_REVOKE_FIRST, "audit_d37_irq_active_revoke_first");
        // Deleting the handler finalises it: the line becomes inactive and can
        // be issued again.
        let r = cap_delete(d1);
        check(r == 0, "audit_d37_handler_delete");
        let d3 = free_slot_from(64);
        #[cfg(target_arch = "x86_64")]
        let r = invoke_caps(IRQCONTROL_SLOT, 63, &[d3, ROOT_DEPTH, 0, 4, 1, 0, 5], &[SELF_CNODE]);
        #[cfg(target_arch = "aarch64")]
        let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER, &[51, 1, d3, ROOT_DEPTH], &[SELF_CNODE]);
        #[cfg(target_arch = "riscv64")]
        let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER, &[51, 1, d3, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == 0, "audit_d37_irq_reissue_after_delete");
        if r == 0 {
            mark_slot(d3);
            let _ = cap_delete(d3);
        }
    }
}
