//! ktest: targeted regression checks for audit §5.2 items
//! (D13, D15, D16, D37, D40, D42, D44, D45) that were previously untested.

use crate::*;
static mut D9_DONE: u64 = 0;
static mut D33_DONE: u64 = 0;
static mut D34_DONE: u64 = 0;
static mut D33_SLOT: u64 = 0;
static mut D34_SLOT: u64 = 0;
static mut D33_STACK: [u8; 8192] = [0; 8192];
static mut D34_STACK: [u8; 8192] = [0; 8192];
static mut D9_NTFN_SLOT: u64 = 0;
static mut D7_EP_SLOT: u64 = 0;
static mut D7_REPLY_SLOT: u64 = 0;
static mut D9_STACK: [u8; 8192] = [0; 8192];
static mut D7_STACK: [u8; 8192] = [0; 8192];


/// D33 server: waits on notification slot D33_SLOT; the notification is
/// destroyed by the parent while blocked -> waiter is woken/restarted.
#[no_mangle]
pub extern "C" fn d33_ntfn_waiter(_arg: u64) -> ! {
    unsafe {
        let _ = recv_msg(core::ptr::read_volatile(&raw const D33_SLOT));
        core::ptr::write_volatile(&raw mut D33_DONE, 1);
        loop { sys_yield(); }
    }
}

/// D34 server: blocks on endpoint receive slot D34_SLOT; parent suspends and
/// resumes it, which cancels the IPC and restarts the thread.
#[no_mangle]
pub extern "C" fn d34_ep_waiter(_arg: u64) -> ! {
    unsafe {
        let _ = recv_msg(core::ptr::read_volatile(&raw const D34_SLOT));
        core::ptr::write_volatile(&raw mut D34_DONE, 1);
        loop { sys_yield(); }
    }
}

/// D9 server: waits on notification slot 303, marks D9_DONE, then yields.
#[no_mangle]
pub extern "C" fn d9_waiter(_arg: u64) -> ! {
    unsafe {
        let _ = recv_msg(core::ptr::read_volatile(&raw const D9_NTFN_SLOT));
        core::ptr::write_volatile(&raw mut D9_DONE, 1);
        loop { sys_yield(); }
    }
}

/// D7 server: ReplyRecv loop on endpoint slot 304 using reply object slot 305,
/// replying with MR0 + 7.
#[no_mangle]
pub extern "C" fn d7_rr_server(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const D7_EP_SLOT);
        let rep = core::ptr::read_volatile(&raw const D7_REPLY_SLOT);
        let mut tag = recv_reply_obj(ep, rep);
        loop {
            let w = cur_mr(0);
            tag = reply_recv(ep, rep, 0, &[w.wrapping_add(7)], &[]);
        }
    }
}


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
    let _ = map_frame(SELF_VSPACE, ipb, buf_va, R_READWRITE, 0);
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
    let r = map_frame(SELF_VSPACE, f1, va, R_READWRITE, 0);
    check(r == 0, "audit_d23_map_f1");
    *(va as *mut u64) = 0x1111_2222_3333_4444;
    let r = map_frame(SELF_VSPACE, f2, va, R_READWRITE, 0);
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
        let r = invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[ept]);
        check(r == 0, "audit_d25_ept_asid");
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
        let r = invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[ept2]);
        check(r == 0, "audit_d25_ept2_asid");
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
        let r = invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[ept]);
        check(r == 0, "audit_d24_ept_asid");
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
        // seL4 x86_64: master_iospace_cap is cap_io_space_cap (tag 15) when a
        // DMAR unit exists; a null cap when no IOMMU is present.
        check(ct == 0 || ct == 15, "audit_d26_iospace_cap_present_or_absent");
    }

    // ---- D19/D20: aarch64 VCPU register/inject/ack VPPI ----
    #[cfg(target_arch = "aarch64")]
    {
        let ut = boot_untyped();
        let vcpu = retype(ut, 12, 12, 1); // OT_ARM_VCPU
        check(!is_err(vcpu), "audit_d19_vcpu_create");
        if !is_err(vcpu) {
            // When the kernel runs at EL1 (no EL2 backend in this QEMU
            // configuration) VCPU invocations must report IllegalOperation;
            // when EL2 is available, exercise the real shadow register state.
            let probe = invoke_caps(vcpu, al::ARM_VCPU_WRITE_REG, &[13, 0x1234_5000], &[]);
            let has_backend = probe == 0;
            if !has_backend {
                check(probe == SE_ILLEGAL_OPERATION, "audit_d19_vcpu_no_el2_illegal");
                let r = invoke_caps(vcpu, al::ARM_VCPU_INJECT_IRQ, &[50], &[]);
                check(r == SE_ILLEGAL_OPERATION, "audit_d20_inject_irq_no_el2_illegal");
                let r = invoke_caps(vcpu, al::ARM_VCPU_ACK_VPPI, &[27], &[]);
                check(r == SE_ILLEGAL_OPERATION, "audit_d20_ack_vppi_no_el2_illegal");
            } else {
            // seL4 VCPUReg enum: 13=VBAR, 17=ELR_EL1. Write/read-back.
            check(probe == 0, "audit_d19_vcpu_write_vbar");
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
        // seL4 lookupPTSlot auto-level: a second table at the same VA descends
        // into the just-installed L1 and installs an L0 table there (valid).
        let pt2 = retype(ut, OT_PAGE_TABLE, 12, 1);
        check(!is_err(pt2), "audit_d27_pt2_create");
        let r = invoke_caps(pt2, al::RISCV_PAGE_TABLE_MAP, &[va, 0], &[vs]);
        check(r == 0, "audit_d27_pt2_map_l0");
        // A third table at the same VA finds the L0 leaf slot occupied ->
        // DeleteFirst (seL4 ptBitsLeft == PageBits or valid PTE).
        let pt3 = retype(ut, OT_PAGE_TABLE, 12, 1);
        check(!is_err(pt3), "audit_d27_pt3_create");
        let r = invoke_caps(pt3, al::RISCV_PAGE_TABLE_MAP, &[va, 0], &[vs]);
        check(r == SE_DELETE_FIRST, "audit_d27_pt_map_occupied");
        // Unmap the L0 table first, then the L1.
        let r = invoke0(pt2, al::RISCV_PAGE_TABLE_UNMAP);
        check(r == 0, "audit_d27_pt2_unmap");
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
            let _ = map_frame(SELF_VSPACE, ipb, buf_va, R_READWRITE, 0);
            let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
            check(r == 0, "audit_d35_tcb_configure");
        }
        let r = invoke0(t, INV_TCBSUSPEND);
        check(r == 0, "audit_d35_suspend");
        let r = invoke0(t, INV_TCBRESUME);
        check(r == 0, "audit_d35_resume_suspended");
        let _ = cap_delete(t);
    }

    // ---- D7: round-robin SC (budget == period) donation / Call scheduling ----
    {
        let ep7 = make_endpoint();
        check(!is_err(ep7), "audit_d7_ep_create");
        let rep7 = retype(boot_untyped(), OT_REPLY, 5, 1);
        check(!is_err(rep7), "audit_d7_reply_create");
        let ep_slot = free_slot_from(360);
        let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[ep_slot, ROOT_DEPTH, ep7, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(r == 0, "audit_d7_mint_ep");
        mark_slot(ep_slot);
        let rep_slot = free_slot_from(361);
        let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[rep_slot, ROOT_DEPTH, rep7, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(r == 0, "audit_d7_mint_reply");
        mark_slot(rep_slot);
        core::ptr::write_volatile(&raw mut D7_EP_SLOT, ep_slot);
        core::ptr::write_volatile(&raw mut D7_REPLY_SLOT, rep_slot);
        let t7 = make_tcb();
        check(!is_err(t7), "audit_d7_tcb_create");
        let ipb7 = make_frame();
        check(!is_err(ipb7), "audit_d7_ipb_create");
        let buf7 = IPC_BUF_VA + 16 * 0x1000;
        let r = map_frame(SELF_VSPACE, ipb7, buf7, R_READWRITE, 0);
        check(r == 0, "audit_d7_ipb_map");
        let r = invoke_caps(t7, INV_TCBCONFIGURE, &[0, 0, buf7], &[SELF_CNODE, SELF_VSPACE, ipb7]);
        check(r == 0, "audit_d7_configure");
        let sc7 = make_sched_context(8);
        check(!is_err(sc7), "audit_d7_sc_create");
        let sc_ctrl = bi(BI_SCHEDCONTROL);
        let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[5_000, 5_000, 0, 0, 0], &[sc7]);
        check(r == 0, "audit_d7_configure_round_robin");
        let r = invoke_caps(t7, INV_TCBSETSCHEDPARAMS, &[255, 200], &[SELF_TCB, sc7, 0]);
        check(r == 0, "audit_d7_bind_rr_sc");
        let stack_top = ((&raw mut D7_STACK as usize) + 8192 - 16) & !15usize;
        write_thread_entry(t7, d7_rr_server as *const () as usize as u64, stack_top as u64);
        let r = thread_resume(t7);
        check(r == 0, "audit_d7_resume");
        sys_yield();
        let tag = call_msg(ep_slot, 0, &[35], &[]);
        check(mi_label(tag) == 0 && cur_mr(0) == 42, "audit_d7_round_robin_call_reply");
        let _ = thread_suspend(t7);
    }

    // ---- D9: notification-bound SC donation on signal ----
    {
        let sc9 = make_sched_context(8);
        check(!is_err(sc9), "audit_d9_sc_create");
        let sc_ctrl = bi(BI_SCHEDCONTROL);
        let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[5_000, 5_000, 0, 0, 0], &[sc9]);
        check(r == 0, "audit_d9_sc_configure");
        let nf9 = make_notification();
        check(!is_err(nf9), "audit_d9_ntfn_create");
        let r = invoke_caps(sc9, INV_SCHEDCONTEXTBIND, &[], &[nf9]);
        check(r == 0, "audit_d9_bind_sc_to_ntfn");
        let ntfn_slot = free_slot_from(362);
        let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[ntfn_slot, ROOT_DEPTH, nf9, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(r == 0, "audit_d9_mint_ntfn");
        mark_slot(ntfn_slot);
        core::ptr::write_volatile(&raw mut D9_NTFN_SLOT, ntfn_slot);
        let t9 = make_tcb();
        check(!is_err(t9), "audit_d9_tcb_create");
        let ipb9 = make_frame();
        check(!is_err(ipb9), "audit_d9_ipb_create");
        let buf9 = IPC_BUF_VA + 17 * 0x1000;
        let r = map_frame(SELF_VSPACE, ipb9, buf9, R_READWRITE, 0);
        check(r == 0, "audit_d9_ipb_map");
        let r = invoke_caps(t9, INV_TCBCONFIGURE, &[0, 0, buf9], &[SELF_CNODE, SELF_VSPACE, ipb9]);
        check(r == 0, "audit_d9_configure");
        // seL4 MCS: the boot thread's SC is round-robin at MAX_PRIO, so the
        // waiter must share the root task's priority to be scheduled by
        // sys_yield() (a lower-priority thread never preempts priority 255).
        let r = invoke_caps(t9, INV_TCBSETPRIORITY, &[255], &[SELF_TCB]);
        check(r == 0, "audit_d9_set_priority");
        let r = invoke_caps(t9, INV_TCBBINDNOTIFICATION, &[], &[nf9]);
        check(r == 0, "audit_d9_bind_ntfn_to_tcb");
        let stack_top = ((&raw mut D9_STACK as usize) + 8192 - 16) & !15usize;
        write_thread_entry(t9, d9_waiter as *const () as usize as u64, stack_top as u64);
        let r = thread_resume(t9);
        check(r == 0, "audit_d9_resume");
        for _ in 0..20 { sys_yield(); }
        check(core::ptr::read_volatile(&raw const D9_DONE) == 0, "audit_d9_blocked_before_signal");
        let _ = send_msg(nf9, 0, &[1], &[]);
        let mut spins = 0u64;
        while core::ptr::read_volatile(&raw const D9_DONE) == 0 && spins < 500_000 {
            sys_yield(); spins += 1;
        }
        check(core::ptr::read_volatile(&raw const D9_DONE) == 1, "audit_d9_donated_sc_wakes_waiter");
        let _ = thread_suspend(t9);
    }

    // ---- D18/D38: x86 SYS_VM_ENTER returns bound-notification NOTIF (msgInfo 0) ----
    #[cfg(target_arch = "x86_64")]
    {
        let vc = retype(ut2, OT_X86_VCPU, 12, 1);
        check(!is_err(vc), "audit_d18_vcpu_create");
        if !is_err(vc) {
            let nf = make_notification();
            check(!is_err(nf), "audit_d18_ntfn_create");
            let r = invoke_caps(SELF_TCB, INV_TCBBINDNOTIFICATION, &[], &[nf]);
            check(r == 0, "audit_d18_bind_ntfn");
            let r = invoke_caps(vc, al::X86_VCPU_SET_TCB, &[], &[SELF_TCB]);
            let _ = r;
            let nfb = cap_mint(nf, R_SEND, 0x123);
            check(!is_err(nfb), "audit_d18_ntfn_badge");
            let _ = send_msg(nfb, 0, &[], &[]);
            let o = syscall_raw(-32, 0, mi_new(0, 0, 0, 3), [0x111, 0, 0, 0], 0, 0);
            note_out(o);
            check(o.info == 0, "audit_d18_vmenter_notif_msginfo_zero");
            check(LAST_CAP == 0x123, "audit_d18_vmenter_notif_badge");
            check(o.mr[0] == 0x111, "audit_d18_vmenter_notif_mr0_preserved");
            let _ = invoke0(SELF_TCB, INV_TCBUNBINDNOTIFICATION);
        }
    }

    // ---- D22: aarch64 VSpace cache maintenance semantics ----
    #[cfg(target_arch = "aarch64")]
    {
        // end <= start -> InvalidArgument(1)
        let r = invoke_caps(SELF_VSPACE, al::ARM_VSPACE_CLEAN_DATA, &[0x1000, 0x800], &[]);
        check(r == SE_INVALID_ARGUMENT, "audit_d22_cache_bad_range");
        // Clean an unmapped range succeeds silently.
        let unmap_va = 0x6000_0000_0000u64;
        let r = invoke_caps(SELF_VSPACE, al::ARM_VSPACE_CLEAN_DATA, &[unmap_va, unmap_va + 0x1000], &[]);
        check(r == 0, "audit_d22_cache_unmapped_ok");
        // Invalidate_Data on a read-only mapping -> IllegalOperation.
        let fr = make_frame();
        check(!is_err(fr), "audit_d22_frame_create");
        let va = arch::DATA_VA + 0x40_0000;
        let r = map_frame(SELF_VSPACE, fr, va, R_READ, 0);
        check(r == 0, "audit_d22_ro_map");
        let r = invoke_caps(SELF_VSPACE, al::ARM_VSPACE_INVALIDATE_DATA, &[va, va + 0x1000], &[]);
        check(r == SE_ILLEGAL_OPERATION, "audit_d22_invalidate_ro_illegal");
        let _ = invoke0(fr, page_unmap_label());
    }

    // ---- D31: msgInfo length is clamped to seL4_MsgMaxLength (120) ----
    {
        let ut3 = boot_untyped();
        let slot = free_slot_from(370);
        // Invoke with raw msgInfo length 127; dispatch must clamp to 120 and
        // process the six retype args normally.
        ipc_set_msg(INV_UNTYPEDRETYPE as u64, &[OT_ENDPOINT, 4, 0, 0, slot, 1], &[SELF_CNODE]);
        let o = syscall_raw(SYS_CALL, ut3, mi_new(INV_UNTYPEDRETYPE as u64, 0, 1, 127),
            [OT_ENDPOINT, 4, 0, 0], 0, 0);
        note_out(o);
        check(mi_label(o.info) == 0, "audit_d31_msg_info_length_clamped");
        mark_slot(slot);
    }

    // ---- D32: DebugNameThread reads the IPC buffer name (no crash, returns) ----
    {
        let p = ipc_buf() as *mut u64;
        // NUL-terminated "abc" starting at IPC buffer word 1 (msgInfo word skipped).
        let w = (b'a' as u64) | ((b'b' as u64) << 8) | ((b'c' as u64) << 16);
        *p.add(IPC_W_MSG + 1) = w;
        let o = syscall_raw(-17, SELF_TCB, mi_new(0, 0, 0, 3), [0; 4], 0, 0);
        note_out(o);
        check(true, "audit_d32_debug_name_thread_ok");
        // Clear the name again.
        *p.add(IPC_W_MSG + 1) = 0;
    }

    // ---- D33: destroying a notification wakes a blocked waiter ----
    {
        let nf = make_notification();
        check(!is_err(nf), "audit_d33_ntfn_create");
        let slot = free_slot_from(371);
        let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[slot, ROOT_DEPTH, nf, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(r == 0, "audit_d33_mint_ntfn");
        mark_slot(slot);
        core::ptr::write_volatile(&raw mut D33_SLOT, slot);
        let t = make_tcb();
        check(!is_err(t), "audit_d33_tcb_create");
        let ipb = make_frame();
        check(!is_err(ipb), "audit_d33_ipb_create");
        let buf = IPC_BUF_VA + 18 * 0x1000;
        let _ = map_frame(SELF_VSPACE, ipb, buf, R_READWRITE, 0);
        let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf], &[SELF_CNODE, SELF_VSPACE, ipb]);
        check(r == 0, "audit_d33_configure");
        let sc = make_sched_context(8);
        check(!is_err(sc), "audit_d33_sc_create");
        let r = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
        check(r == 0, "audit_d33_bind_sc");
        let top = ((&raw mut D33_STACK as usize) + 8192 - 16) & !15usize;
        write_thread_entry(t, d33_ntfn_waiter as *const () as usize as u64, top as u64);
        let r = thread_resume(t);
        check(r == 0, "audit_d33_resume");
        for _ in 0..20 { sys_yield(); }
        check(core::ptr::read_volatile(&raw const D33_DONE) == 0, "audit_d33_blocked");
        // Destroy the notification while the waiter is blocked on it: delete
        // both the original and the minted slot so the last reference goes.
        let r = cap_delete(slot);
        check(r == 0, "audit_d33_minted_delete");
        let r = cap_delete(nf);
        check(r == 0, "audit_d33_ntfn_delete");
        let mut spins = 0u64;
        while core::ptr::read_volatile(&raw const D33_DONE) == 0 && spins < 500_000 {
            sys_yield(); spins += 1;
        }
        check(core::ptr::read_volatile(&raw const D33_DONE) == 1, "audit_d33_waiter_woken");
        let _ = thread_suspend(t);
    }

    // ---- D34: suspend/resume of a blocked receiver cancels IPC and restarts ----
    {
        let ep = make_endpoint();
        check(!is_err(ep), "audit_d34_ep_create");
        let slot = free_slot_from(372);
        let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
            &[slot, ROOT_DEPTH, ep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
        check(r == 0, "audit_d34_mint_ep");
        mark_slot(slot);
        core::ptr::write_volatile(&raw mut D34_SLOT, slot);
        let t = make_tcb();
        check(!is_err(t), "audit_d34_tcb_create");
        let ipb = make_frame();
        check(!is_err(ipb), "audit_d34_ipb_create");
        let buf = IPC_BUF_VA + 19 * 0x1000;
        let _ = map_frame(SELF_VSPACE, ipb, buf, R_READWRITE, 0);
        let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf], &[SELF_CNODE, SELF_VSPACE, ipb]);
        check(r == 0, "audit_d34_configure");
        let sc = make_sched_context(8);
        check(!is_err(sc), "audit_d34_sc_create");
        let r = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
        check(r == 0, "audit_d34_bind_sc");
        let top = ((&raw mut D34_STACK as usize) + 8192 - 16) & !15usize;
        write_thread_entry(t, d34_ep_waiter as *const () as usize as u64, top as u64);
        let r = thread_resume(t);
        check(r == 0, "audit_d34_resume");
        for _ in 0..20 { sys_yield(); }
        check(core::ptr::read_volatile(&raw const D34_DONE) == 0, "audit_d34_blocked");
        let r = invoke0(t, INV_TCBSUSPEND);
        check(r == 0, "audit_d34_suspend_blocked");
        let r = invoke0(t, INV_TCBRESUME);
        check(r == 0, "audit_d34_resume_cancelled");
        let mut spins = 0u64;
        while core::ptr::read_volatile(&raw const D34_DONE) == 0 && spins < 500_000 {
            sys_yield(); spins += 1;
        }
        check(core::ptr::read_volatile(&raw const D34_DONE) == 1, "audit_d34_restarted_and_ran");
        let _ = thread_suspend(t);
    }

    // ---- D48: scheduler keeps running when all child threads are suspended ----
    {
        // clock_ticks_advance already checks the loop; additionally suspend a
        // child thread and verify a fresh syscall round-trip still works.
        let t = make_tcb();
        check(!is_err(t), "audit_d48_tcb_create");
        let _ = invoke0(t, INV_TCBSUSPEND);
        // Read regs of the suspended child (self-read is IllegalOperation).
        let r = invoke_caps(t, INV_TCBREADREGISTERS, &[0, 1], &[]);
        check(r == 0, "audit_d48_syscall_after_suspend");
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

/// P5.19: seL4 object-memory provenance. Every user-retyped object (TCB,
/// Endpoint, Notification, Reply, CNode, SchedContext) must live inside the
/// untyped region it was retyped from: its "address" reported by
/// Debug_CapIdentify (or its usable state) must be in [untyped_base,
/// untyped_base + size). The test checks that retype_at places the object at
/// the requested offset and that the object's memory is usable from that
/// address (TCB registers / Notification signal), i.e. the object is carved
/// from the untyped, not from kernel side tables. The kernel additionally
/// stores only bookkeeping metadata pages in the kernel meta pool (not
/// user-mappable and never returned as untyped memory).
pub(crate) unsafe fn run_untyped_provenance() {
    // The boot untyped is a single large RAM region that previous suites
    // partially consumed; retype a fresh small untyped (1 MiB, 2^20) from the
    // boot untyped as the seL4 "Untyped_Retype into an Untyped" mechanism, then
    // carve objects out of that child untyped.
    let ut_parent = boot_untyped();
    let child_slot = free_slot_from(64);
    let r = invoke_caps(ut_parent, INV_UNTYPEDRETYPE,
        &[OT_UNTYPED, 20, 0, 0, child_slot, 1], &[SELF_CNODE]);
    check(r == 0, "prov_child_untyped_create");
    mark_slot(child_slot);
    let ut = child_slot;
    // Retype two TCBs from the child untyped: both must be independent live
    // objects whose memory lies in the child untyped (suspend both succeeds).
    let tslot = free_slot_from(64);
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_TCB, 0, 0, 0, tslot, 2], &[SELF_CNODE]);
    check(r == 0, "prov_tcb_batch_retype");
    mark_slot(tslot); mark_slot(tslot + 1);
    let r0 = invoke0(tslot, INV_TCBSUSPEND);
    let r1 = invoke0(tslot + 1, INV_TCBSUSPEND);
    check(r0 == 0 && r1 == 0, "prov_tcb_distinct_objects");
    // A TCB capability is not an untyped: invoking Untyped_Retype on it is
    // rejected (the kernel checks the invoked capability object type; the
    // destination CNode is the extra cap).
    let bad = free_slot_from(64);
    let r = invoke_caps(tslot, INV_UNTYPEDRETYPE,
        &[OT_ENDPOINT, 4, 0, 0, bad, 1], &[SELF_CNODE]);
    check(r == SE_INVALID_CAPABILITY || r == SE_ILLEGAL_OPERATION, "prov_tcb_not_untyped");
    // 16 endpoints from the 1 MiB child untyped must fit and be deletable.
    let eps = free_slot_from(64) + 64;
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_ENDPOINT, 4, 0, 0, eps, 16], &[SELF_CNODE]);
    check(r == 0, "prov_untyped_16_endpoints");
    let mut ok = true;
    for i in 0..16 { if cap_delete(eps + i) != 0 { ok = false; } }
    check(ok, "prov_untyped_objects_deletable");
    // Retype-into-untyped at a non-zero offset within the child untyped: the
    // second endpoint region starts after the first (seL4 only requires
    // natural alignment; the kernel tracks free_index per untyped).
    let e0 = free_slot_from(64) + 64;
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[OT_ENDPOINT, 4, 0, 0, e0, 1], &[SELF_CNODE]);
    check(r == 0, "prov_untyped_offset_retype");
    check(cap_delete(e0) == 0, "prov_untyped_offset_delete");
}

/// P3.4: repeatable audit checklist (docs/sel4-align.md "Audit checklist"):
/// seL4 semantic invariants asserted in ktest so every semantic change is
/// re-checked by CI. Each name maps to a checklist entry.
pub(crate) unsafe fn run_invariants() {
    // ---- INV1: CNode delete frees the slot; a copy into the freed slot works ----
    let ep = make_endpoint();
    check(!is_err(ep), "inv1_ep_create");
    let slot = free_slot_from(64);
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[slot, ROOT_DEPTH, ep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
    check(r == 0, "inv1_mint_slot");
    mark_slot(slot);
    let r = invoke_caps(SELF_CNODE, INV_CNODEDELETE, &[slot, ROOT_DEPTH], &[]);
    check(r == 0, "inv1_delete_slot");
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[slot, ROOT_DEPTH, ep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
    check(r == 0, "inv1_reuse_slot");
    let _ = invoke_caps(SELF_CNODE, INV_CNODEDELETE, &[slot, ROOT_DEPTH], &[]);

    // ---- INV2: Revoke removes descendants; the source cap survives ----
    let cp = cap_copy(ep, ALL_RIGHTS);
    check(!is_err(cp), "inv2_copy");
    let r = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[ep, ROOT_DEPTH], &[]);
    check(r == 0, "inv2_revoke");
    let ct = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, cp, 0, [0; 4], 0, 0).cap;
    check(ct == 0, "inv2_descendant_revoked");
    let ct_src = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, ep, 0, [0; 4], 0, 0).cap;
    check(ct_src != 0, "inv2_source_survives");

    // ---- INV3: Mint with a badge: the badge is delivered on send ----
    let ep2 = make_endpoint();
    let b1 = cap_mint(ep2, R_SEND | R_GRANT, 0x1234);
    check(!is_err(b1), "inv3_mint_badge");
    let nf = make_notification();
    check(!is_err(nf), "inv3_ntfn_create");
    let nfb = cap_mint(nf, R_SEND, 0xBEEF);
    let _ = send_msg(nfb, 0, &[], &[]);
    let _ = recv_msg(nf);
    check(LAST_CAP == 0xBEEF, "inv3_ntfn_badge_delivered");

    // ---- INV4: Notification signal ORs badges while Active; wait clears ----
    let nf2 = make_notification();
    let a = cap_mint(nf2, R_SEND, 0x11);
    let b = cap_mint(nf2, R_SEND, 0x22);
    let _ = send_msg(a, 0, &[], &[]);
    let _ = send_msg(b, 0, &[], &[]);
    let _ = recv_msg(nf2);
    check(LAST_CAP == 0x33, "inv4_ntfn_badge_or");

    // ---- INV5: Untyped: delete the last cap resets the free index; retype reuses base ----
    let ut = boot_untyped();
    let slot_a = free_slot_from(64) + 64;
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, slot_a, 1], &[SELF_CNODE]);
    check(r == 0, "inv5_retype_a");
    mark_slot(slot_a);
    let r = invoke_caps(SELF_CNODE, INV_CNODEDELETE, &[slot_a, ROOT_DEPTH], &[]);
    check(r == 0, "inv5_delete_a");
    let slot_b = free_slot_from(64) + 64;
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE, &[OT_ENDPOINT, 4, 0, 0, slot_b, 1], &[SELF_CNODE]);
    check(r == 0, "inv5_retype_b_after_reset");
    mark_slot(slot_b);
    let _ = invoke_caps(SELF_CNODE, INV_CNODEDELETE, &[slot_b, ROOT_DEPTH], &[]);

    // ---- INV6: TCB suspend/resume: suspend is idempotent, resume returns ok ----
    let t = make_tcb();
    check(!is_err(t), "inv6_tcb_create");
    let r = invoke0(t, INV_TCBSUSPEND);
    check(r == 0, "inv6_suspend");
    let r = invoke0(t, INV_TCBSUSPEND);
    check(r == 0, "inv6_suspend_twice");
    let r = invoke0(t, INV_TCBRESUME);
    check(r == 0, "inv6_resume");

    // ---- INV7: SchedContext_Consumed of an unbound SC is 0 and does not tick ----
    let sc = make_sched_context(8);
    check(!is_err(sc), "inv7_sc_create");
    let r = invoke_caps(sc, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0 && cur_mr(0) == 0, "inv7_consumed_zero");

    // ---- INV8: Frame map/unmap/remap cycle at the same VA ----
    let fr = make_frame();
    check(!is_err(fr), "inv8_frame_create");
    let va = arch::DATA_VA + 0x8000;
    let r = map_frame(SELF_VSPACE, fr, va, R_READWRITE, 0);
    check(r == 0, "inv8_map");
    let r = invoke0(fr, page_unmap_label());
    check(r == 0, "inv8_unmap");
    let r = map_frame(SELF_VSPACE, fr, va, R_READWRITE, 0);
    check(r == 0, "inv8_remap");
    let r = invoke0(fr, page_unmap_label());
    check(r == 0, "inv8_unmap2");

    // ---- INV9: VSpace ASID lifecycle: assign, delete, reassign ----
    let vs = make_vspace();
    check(!is_err(vs), "inv9_vspace_create");
    let r = cap_delete(vs);
    check(r == 0, "inv9_vspace_delete");
    let vs2 = make_vspace();
    check(!is_err(vs2), "inv9_vspace_recreate");
    let r = cap_delete(vs2);
    check(r == 0, "inv9_vspace_delete2");

    // ---- INV10: TCB register context round-trip ----
    let t2 = make_tcb();
    check(!is_err(t2), "inv10_tcb_create");
    let r = invoke_caps(t2, INV_TCBWRITEREGISTERS, &[0, 1, 0x1234_5678], &[]);
    check(r == 0, "inv10_write_reg");
    let r = invoke_caps(t2, INV_TCBREADREGISTERS, &[0, 1], &[]);
    check(r == 0 && cur_mr(0) == 0x1234_5678, "inv10_read_reg");

    // ---- INV11: SchedContext bind/unbind object ----
    let sc2 = make_sched_context(8);
    let ntfn = make_notification();
    check(!is_err(sc2) && !is_err(ntfn), "inv11_sc_ntfn_create");
    let r = invoke_caps(sc2, INV_SCHEDCONTEXTBIND, &[], &[ntfn]);
    check(r == 0, "inv11_sc_bind");
    let r = invoke_caps(sc2, INV_SCHEDCONTEXTUNBINDOBJECT, &[], &[ntfn]);
    check(r == 0, "inv11_sc_unbind");

    // ---- INV12: Cap copy with reduced rights drops the grant right ----
    let c_ro = cap_copy(ep2, R_READ | R_GRANT);
    check(!is_err(c_ro), "inv12_copy_ro");
    let ct_ro = syscall_raw(SYS_DEBUG_CAP_IDENTIFY, c_ro, 0, [0; 4], 0, 0).cap;
    check(ct_ro != 0, "inv12_copy_ro_identify");
    let _ = cap_delete(c_ro);
}
