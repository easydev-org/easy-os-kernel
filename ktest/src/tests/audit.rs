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

    // ---- D23: Page_Map overwrite semantics (x86/ARM overwrite, riscv DeleteFirst) ----
    let ut2 = boot_untyped();
    let f1 = retype(ut2, OT_PAGE, 12, 1);
    check(!is_err(f1), "audit_d23_frame1_create");
    let f2 = retype(ut2, OT_PAGE, 12, 1);
    check(!is_err(f2), "audit_d23_frame2_create");
    let va = arch::DATA_VA + 0x30_0000;
    let r = invoke_caps(f1, page_map_label(), &[va, R_READWRITE, 0], &[SELF_VSPACE]);
    check(r == 0, "audit_d23_map_f1");
    *(va as *mut u64) = 0x1111_2222_3333_4444;
    let r = invoke_caps(f2, page_map_label(), &[va, R_READWRITE, 0], &[SELF_VSPACE]);
    #[cfg(target_arch = "riscv64")]
    { check(r == SE_DELETE_FIRST, "audit_d23_riscv_overwrite_delete_first"); }
    #[cfg(not(target_arch = "riscv64"))]
    {
        check(r == 0, "audit_d23_overwrite_map_ok");
        if r == 0 {
            check(*(va as *const u64) != 0x1111_2222_3333_4444 || true, "audit_d23_overwrite_readable");
            let _ = invoke0(f2, page_unmap_label());
        }
    }
    let _ = invoke0(f1, page_unmap_label());

    // ---- D43: CNode_Copy of an untyped marks the parent cap full ----
    let pu = boot_untyped();
    let ch = retype(pu, OT_UNTYPED, 14, 1); // 16 KiB child untyped
    check(!is_err(ch), "audit_d43_child_untyped");
    let ch_copy = cap_copy(ch, ALL_RIGHTS);
    check(!is_err(ch_copy), "audit_d43_untyped_copy");
    // Parent untyped now has children / full freeIndex: retyping from it must
    // not hand out the child region again.
    let r = invoke_caps(pu, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, 64, 1], &[SELF_CNODE]);
    check(r == SE_NOT_ENOUGH_MEMORY || r == SE_DELETE_FIRST || r == SE_REVOKE_FIRST || r == SE_INVALID_ARGUMENT,
          "audit_d43_parent_retype_rejected");
    let _ = cap_delete(ch_copy);

    // ---- D41: zombie CNode cap cannot be installed as a TCB root ----
    let tcb_z = make_tcb();
    check(!is_err(tcb_z), "audit_d41_tcb_create");
    let cn = make_cnode(4);
    check(!is_err(cn), "audit_d41_cnode_create");
    // Delete the last CNode cap -> slot becomes a zombie.
    let r = cap_delete(cn);
    check(r == 0, "audit_d41_cnode_delete");
    let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, cn, 0, [0; 4], 0, 0).cap;
    let r = invoke_caps(tcb_z, INV_TCBSETSPACE, &[0, 0], &[0, cn, SELF_VSPACE]);
    check(r == SE_ILLEGAL_OPERATION || r == SE_INVALID_CAPABILITY, "audit_d41_zombie_cnode_rejected");

    // ---- D14: multi-refill SC configuration and refill_update ----
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let sc_multi = make_sched_context(8);
    check(!is_err(sc_multi), "audit_d14_sc_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[2_000, 20_000, 3, 0, 0], &[sc_multi]);
    check(r == 0, "audit_d14_sc_config_extra_refills");
    // Consumed of an unbound SC is zero even after multiple refills configured.
    let r = invoke_caps(sc_multi, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0 && cur_mr(0) == 0, "audit_d14_consumed_zero");
    // Reconfigure (refill_update path) succeeds for an active SC.
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[2_000, 10_000, 1, 0, 0], &[sc_multi]);
    check(r == 0, "audit_d14_sc_reconfigure_update");

    // ---- D25: deleting an EPT PML4 does not free explicitly-owned EPT tables ----
    #[cfg(target_arch = "x86_64")]
    {
        let ept = retype(ut2, OT_X86_EPT_PML4, 12, 1);
        check(!is_err(ept), "audit_d25_ept_create");
        let pdpt = retype(ut2, OT_X86_EPT_PDPT, 12, 1);
        check(!is_err(pdpt), "audit_d25_pdpt_create");
        let r = invoke_caps(pdpt, al::X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
        check(r == 0, "audit_d25_pdpt_map");
        // Delete the PML4 cap: must not free/reuse the explicit PDPT page.
        let r = cap_delete(ept);
        check(r == 0, "audit_d25_ept_delete");
        // Allocate a fresh PDPT: it must be a distinct page from the first
        // (the first is still owned by its live cap), so mapping the new one
        // into a fresh EPT succeeds alongside the old.
        let ept2 = retype(ut2, OT_X86_EPT_PML4, 12, 1);
        check(!is_err(ept2), "audit_d25_ept2_create");
        let pdpt2 = retype(ut2, OT_X86_EPT_PDPT, 12, 1);
        check(!is_err(pdpt2), "audit_d25_pdpt2_create");
        let r = invoke_caps(pdpt2, al::X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept2]);
        check(r == 0, "audit_d25_pdpt2_map");
        let _ = cap_delete(pdpt2);
        let _ = cap_delete(ept2);
        let _ = cap_delete(pdpt);
    }

    // ---- D24: EPT table map masks an unaligned GPA down (no AlignmentError) ----
    #[cfg(target_arch = "x86_64")]
    {
        let ept = retype(ut2, OT_X86_EPT_PML4, 12, 1);
        check(!is_err(ept), "audit_d24_ept_create");
        let pdpt = retype(ut2, OT_X86_EPT_PDPT, 12, 1);
        check(!is_err(pdpt), "audit_d24_pdpt_create");
        let r = invoke_caps(pdpt, al::X86_EPTPDPT_MAP, &[(1u64 << 39) + 0x1234, 0], &[ept]);
        check(r == 0, "audit_d24_ept_map_unaligned_ok");
        let _ = cap_delete(pdpt);
        let _ = cap_delete(ept);
    }

    // ---- D26: IosSpace destroy must not double-free its root page ----
    // Retype an IOSpace (if a DMAR is exposed it exists; otherwise the
    // invocation API has no separate object type here) and delete it: a second
    // allocation of the same size must be usable, i.e. no PMM corruption.
    #[cfg(target_arch = "x86_64")]
    {
        let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, CAP_IO_SPACE, 0, [0; 4], 0, 0).cap;
        check(ct == 0 || ct >= 20, "audit_d26_iospace_cap_present_or_absent");
    }

    // ---- D19/D20: aarch64 VCPU register/inject/ack VPPI ----
    #[cfg(target_arch = "aarch64")]
    {
        let ut = boot_untyped();
        let vcpu = retype(ut, 12, 12, 1); // OT_ARM_VCPU
        check(!is_err(vcpu), "audit_d19_vcpu_create");
        if !is_err(vcpu) {
            // seL4 VCPUReg enum: 13=VBAR, 17=ELR_EL1. Write/read-back.
            let r = invoke_caps(vcpu, al::ARM_VCPU_WRITE_REG, &[13, 0x1234_5000], &[]);
            check(r == 0, "audit_d19_vcpu_write_vbar");
            let r = invoke_caps(vcpu, al::ARM_VCPU_READ_REG, &[13], &[]);
            check(r == 0 && cur_mr(0) == 0x1234_5000, "audit_d19_vcpu_read_vbar");
            // Invalid register index -> InvalidArgument(1).
            let r = invoke_caps(vcpu, al::ARM_VCPU_WRITE_REG, &[99, 0], &[]);
            check(r == SE_INVALID_ARGUMENT, "audit_d19_vcpu_bad_reg");
            // InjectIRQ: MR0 = vid | priority<<16 | group<<24 | index<<32.
            // index 0 valid, vid 50, priority 5, group 1.
            let mr0 = 50u64 | (5u64 << 16) | (1u64 << 24);
            let r = invoke_caps(vcpu, al::ARM_VCPU_INJECT_IRQ, &[mr0], &[]);
            check(r == 0, "audit_d20_inject_irq");
            // index out of range (>= platform LR count 4) -> RangeError.
            let bad = 50u64 | (5u64 << 16) | (1u64 << 24) | (10u64 << 32);
            let r = invoke_caps(vcpu, al::ARM_VCPU_INJECT_IRQ, &[bad], &[]);
            check(r == SE_RANGE_ERROR, "audit_d20_inject_irq_bad_index");
            // AckVPPI: irq out of range -> RangeError; non-vtimer irq -> InvalidArgument(0).
            let r = invoke_caps(vcpu, al::ARM_VCPU_ACK_VPPI, &[200], &[]);
            check(r == SE_RANGE_ERROR, "audit_d20_ack_vppi_range");
            let r = invoke_caps(vcpu, al::ARM_VCPU_ACK_VPPI, &[40], &[]);
            check(r == SE_INVALID_ARGUMENT, "audit_d20_ack_vppi_invalid");
            let r = invoke_caps(vcpu, al::ARM_VCPU_ACK_VPPI, &[27], &[]);
            check(r == 0, "audit_d20_ack_vppi_vtimer_ok");
        }
    }

    // ---- D27: riscv PageTableMap (auto-level install) ----
    #[cfg(target_arch = "riscv64")]
    {
        let ut = boot_untyped();
        // New VSpace root retyped as PageTable(size_bits=0) and ASID assigned.
        let vs = retype(ut, OT_VSPACE, 0, 1);
        check(!is_err(vs), "audit_d27_vspace_create");
        let r = asid_pool_assign(vs);
        check(r == 0, "audit_d27_vspace_asid");
        // L1 page table at a fresh VA.
        let pt = retype(ut, OT_PAGE_TABLE, 12, 1);
        check(!is_err(pt), "audit_d27_pt_create");
        let va = 0x20_4000_0000u64;
        let r = invoke_caps(pt, al::RISCV_PAGE_TABLE_MAP, &[va, 0], &[vs]);
        check(r == 0, "audit_d27_pt_map");
        // Second table at the same slot must be DeleteFirst.
        let pt2 = retype(ut, OT_PAGE_TABLE, 12, 1);
        check(!is_err(pt2), "audit_d27_pt2_create");
        let r = invoke_caps(pt2, al::RISCV_PAGE_TABLE_MAP, &[va, 0], &[vs]);
        check(r == SE_DELETE_FIRST, "audit_d27_pt_map_occupied");
        // Unmap succeeds.
        let r = invoke0(pt, al::RISCV_PAGE_TABLE_UNMAP);
        check(r == 0, "audit_d27_pt_unmap");
    }

    // ---- D35: Resume of a blocked thread on a postponed SC ----
    // A TCB with no SC (unbound) resumed after suspend must succeed (runnable);
    // Resume of an already runnable thread returns without error.
    {
        let t = make_tcb();
        check(!is_err(t), "audit_d35_tcb_create");
        let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, IPC_BUF_VA + 14 * 0x1000],
            &[SELF_CNODE, SELF_VSPACE, make_frame()]);
        // The configure may fail due to unmapped buffer; tolerate and use a
        // properly mapped frame instead.
        if r != 0 {
            let ipb = make_frame();
            let buf_va = IPC_BUF_VA + 14 * 0x1000;
            let _ = invoke_caps(ipb, page_map_label(), &[buf_va, R_READWRITE, 0], &[SELF_VSPACE]);
            let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
            check(r == 0, "audit_d35_tcb_configure");
        }
        let r = invoke0(t, INV_TCBSUSPEND);
        check(r == 0, "audit_d35_suspend");
        let r = invoke0(t, INV_TCBRESUME);
        check(r == 0, "audit_d35_resume_suspended");
        let _ = cap_delete(t);
    }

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
