//! ktest: IRQ handling / Domain / SchedControl (seL4).

use crate::*;

pub(crate) unsafe fn run() {
    // IRQControl issue: create an IRQHandler for an unused IRQ line.
    let dest = free_slot_from(64);
    #[cfg(target_arch = "x86_64")]
    let r = invoke_caps(IRQCONTROL_SLOT, 63,
        &[dest, ROOT_DEPTH, 0, 5, 1, 0, 4], &[SELF_CNODE]);
    #[cfg(target_arch = "aarch64")]
    let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER,
        &[50, 1, dest, ROOT_DEPTH], &[SELF_CNODE]);
    #[cfg(target_arch = "riscv64")]
    let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER,
        &[50, 1, dest, ROOT_DEPTH], &[SELF_CNODE]);
    check(r == 0, "virt_irq_get");
    if r == 0 { mark_slot(dest); }
    #[cfg(target_arch = "x86_64")]
    {
        // Legacy IRQIssueIRQHandler is unavailable under the IOAPIC controller.
        let r = invoke_caps(IRQCONTROL_SLOT, INV_IRQISSUEIRQHANDLER,
            &[5, dest, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_ILLEGAL_OPERATION, "virt_irq_get_legacy_ioapic_illegal");
    }
    #[cfg(target_arch = "aarch64")]
    {
        // PPI (< 32) requires TriggerCore; Trigger rejects it.
        let d_ppi = free_slot_from(64);
        let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER,
            &[26, 1, d_ppi, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_ILLEGAL_OPERATION, "virt_irq_trigger_ppi_rejected");
        // qemu-arm-virt maxIRQ = 159: 160 is out of range.
        let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER,
            &[160, 1, d_ppi, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_RANGE_ERROR, "virt_irq_over_max_irq_rejected");
        // Reserved SPI (VGIC maintenance 25) cannot be issued even via TriggerCore.
        let r = invoke_caps(IRQCONTROL_SLOT, al::ARM_IRQ_ISSUE_TRIGGER_CORE,
            &[25, 1, d_ppi, ROOT_DEPTH, 0], &[SELF_CNODE]);
        check(r == SE_REVOKE_FIRST, "virt_irq_reserved_rejected");
    }
    #[cfg(target_arch = "riscv64")]
    {
        // qemu-riscv-virt: PLIC_MAX_IRQ=95, then IPI0=96/IPI1=97 (SMP) and
        // KERNEL_TIMER_IRQ=98 (96 in UP); maxIRQ = KERNEL_TIMER_IRQ. 99 is out
        // of range, 0 is invalid, and the kernel timer IRQ is reserved.
        let d_bad = free_slot_from(64);
        let timer = if cfg!(easyos_up) { 96u64 } else { 98u64 };
        let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER,
            &[timer + 1, 1, d_bad, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_RANGE_ERROR, "virt_irq_over_max_irq_rejected");
        let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER,
            &[timer, 1, d_bad, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_REVOKE_FIRST, "virt_irq_reserved_rejected");
        let r = invoke_caps(IRQCONTROL_SLOT, al::RISCV_IRQ_ISSUE_TRIGGER,
            &[0, 1, d_bad, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_RANGE_ERROR, "virt_irq_zero_rejected");
    }
    // Set / clear the IRQ handler's notification.
    let nf = make_notification();
    check(!is_err(nf), "virt_irq_ntfn_create");
    let r = invoke_caps(dest, INV_IRQSETIRQHANDLER, &[], &[nf]);
    check(r == 0, "virt_irq_set_handler");
    let r = invoke0(dest, INV_IRQCLEARIRQHANDLER);
    check(r == 0, "virt_irq_clear_handler");
    let r = invoke0(dest, INV_IRQACKIRQ);
    check(r == 0, "virt_irq_ack");

    // DomainSet_Set.
    let tcb = make_tcb();
    check(!is_err(tcb), "virt_domain_tcb");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSETSET, &[1], &[tcb]);
    check(r == 0, "virt_domain_set");

    // SchedControl_ConfigureFlags.
    let sc = make_sched_context(7);
    check(!is_err(sc), "virt_sc_create");
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10, 100, 0, 0, 0], &[sc]);
    check(r == 0, "virt_sched_control_configure");

    // MCS budget/period are microseconds: budget > period -> RangeError.
    let sc2 = make_sched_context(7);
    check(!is_err(sc2), "virt_sc2_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[500_000, 100_000, 0, 0, 0], &[sc2]);
    check(r == SE_RANGE_ERROR, "virt_sched_control_budget_gt_period");
    // seL4 refill_absolute_max(size_bits): MIN_REFILLS=2 plus extra refills for
    // the SC object size (128 bytes = 2^7 -> CoreSchedContextBytes=128 -> 0
    // extra); a 256-byte SC (bits 8) has 8 extra refills.
    let sc256 = make_sched_context(8);
    check(!is_err(sc256), "virt_sc256_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10, 100, 8, 0, 0], &[sc256]);
    check(r == 0, "virt_sched_control_extra_refills_max");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10, 100, 9, 0, 0], &[sc256]);
    check(r == SE_RANGE_ERROR, "virt_sched_control_extra_refills_over");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10, 100, 1, 0, 0], &[sc2]);
    check(r == SE_RANGE_ERROR, "virt_sched_control_min_sc_no_extra_refills");

    // Round-robin: budget == period is accepted and kept runnable.
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[1_000_000, 1_000_000, 0, 0, 0], &[sc2]);
    check(r == 0, "virt_sched_control_round_robin");

    // DomainScheduleConfigure: seL4 domain.c validation.
    // Default boot schedule is { dschedule_make(0, DSCHED_MAX_DURATION) }; the
    // last entry is reserved as the end marker.
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[0, 1, 100], &[]);
    check(r == 0, "virt_domain_sched_configure");
    // index >= len-1 -> RangeError(0, len-2)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[15, 0, 10], &[]);
    check(r == SE_RANGE_ERROR, "virt_domain_sched_index_range");
    // domain >= NUM_DOMAINS -> RangeError(0, NUM_DOMAINS-1)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[1, 16, 10], &[]);
    check(r == SE_RANGE_ERROR, "virt_domain_sched_domain_range");
    // duration > 56-bit max -> InvalidArgument(2)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[1, 0, 1u64 << 56], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_duration_range");
    // duration == 0 && domain != 0 -> InvalidArgument(1)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[1, 1, 0], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_end_marker_bad_domain");
    // starting schedule's duration must not be zero -> InvalidArgument(2)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[0, 0, 0], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_start_zero_duration");
    // end marker can be configured as {0, 0}
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[2, 0, 0], &[]);
    check(r == 0, "virt_domain_sched_end_marker");
    // SetStart: index 2 is an end marker -> InvalidArgument(0); index 15 is in
    // range -> RangeError(0, len-1); index 0 ok.
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[2], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_start_end_marker");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[16], &[]);
    check(r == SE_RANGE_ERROR, "virt_domain_sched_start_range");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[0], &[]);
    check(r == 0, "virt_domain_sched_start_ok");

    // Restore the boot default (domain 0, very long duration) so later tests
    // (whose threads are all in domain 0) remain schedulable.
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[0, 0, 1_000_000], &[]);
    check(r == 0, "virt_domain_sched_restore");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[0], &[]);
    check(r == 0, "virt_domain_sched_restore_start");

    // TCB_BindNotification: wrong cap type is IllegalOperation (not InvalidCapability).
    let tcb2 = make_tcb();
    check(!is_err(tcb2), "virt_bind_ntfn_tcb");
    let r = invoke_caps(tcb2, INV_TCBBINDNOTIFICATION, &[], &[ep_dummy()]);
    check(r == SE_ILLEGAL_OPERATION, "virt_bind_ntfn_wrong_type_illegal");

    #[cfg(target_arch = "x86_64")]
    run_vtx();
    // seL4 riscv has no VCPU object type: retyping the riscv VCPU object type
    // number (the old easyos extension) is rejected as an invalid object type.
    #[cfg(target_arch = "riscv64")]
    {
        let ut = boot_untyped();
        let r = retype(ut, 17, 12, 1);
        check(is_err(r), "virt_riscv_no_vcpu_object_type");
    }
}

unsafe fn ep_dummy() -> u64 { make_endpoint() }

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn run_vtx() {
    use crate::harness::al::*;
    // 1) EPT PML4 + Frame retyped from untyped; X86_PageMapEPT maps the frame
    //    into the EPT at a GPA with R/W/X permissions, Page_Unmap removes it.
    let ut = boot_untyped();
    let ept = retype(ut, OT_X86_EPT_PML4, 12, 1);
    check(!is_err(ept), "vtx_ept_pml4_retype");
    if is_err(ept) { return; }
    let ept_pa = retype(ut, OT_PAGE, 12, 1);
    check(!is_err(ept_pa), "vtx_ept_frame_retype");
    // seL4 decodeX86EPTPageMap: the EPT PML4 must be mapped (ASID assigned).
    let r = invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[ept]);
    check(r == 0, "vtx_ept_asid_assign");
    let gpa = 0x1000u64;
    let r = invoke_caps(ept_pa, X86_PAGE_MAP_EPT,
        &[gpa, R_READWRITE, 0], &[ept]);
    check(r == 0, "vtx_ept_frame_map");
    let r = invoke0(ept_pa, page_unmap_label());
    check(r == 0, "vtx_ept_frame_unmap");
    let r = invoke_caps(ept_pa, X86_PAGE_MAP_EPT,
        &[gpa, R_READWRITE, 0], &[ept]);
    check(r == 0, "vtx_ept_frame_remap");

    // 2) VCPU retype (vmm::create -> VMXON/VMCLEAR/VMPTRLD when available).
    let vcpu = retype(ut, OT_X86_VCPU, 12, 1);
    check(!is_err(vcpu), "vtx_vcpu_retype");
    // On hosts without VT-x (e.g. AMD CI runners) the VCPU has no VMX handle;
    // VMCS/I/O-port/MSR/VM-entry invocations must return IllegalOperation. On
    // VT-x hosts they execute normally.
    let wr_r = if !is_err(vcpu) {
        invoke_caps(vcpu, X86_VCPU_WRITE_REGISTERS,
            &[0xaaaa, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14], &[])
    } else { SE_ILLEGAL_OPERATION };
    let vtx_host = !is_err(vcpu) && wr_r == 0;
    if !is_err(vcpu) {
        // Write/read a guest VMCS field (guest RIP 0x681e) through the VCPU.
        let r = invoke_caps(vcpu, X86_VCPU_WRITE_VMCS, &[0x681e, 0x1234], &[]);
        if vtx_host { check(r == 0, "vtx_vcpu_write_vmcs"); }
        else { check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_write_vmcs_no_vtx_illegal"); }
        let r = invoke_caps(vcpu, X86_VCPU_READ_VMCS, &[0x681e], &[]);
        if vtx_host { check(r == 0 && cur_mr(0) == 0x1234, "vtx_vcpu_read_vmcs"); }
        else { check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_read_vmcs_no_vtx_illegal"); }
        // WriteRegisters (15 GPRs: seL4 VCPUContext order).
        if vtx_host { check(wr_r == 0, "vtx_vcpu_write_registers"); }
        else { check(wr_r == SE_ILLEGAL_OPERATION, "vtx_vcpu_write_registers_no_vtx_illegal"); }
        // VCPU_SetTCB requires a TCB cap (wrong cap type -> IllegalOperation).
        let r = invoke_caps(vcpu, X86_VCPU_SET_TCB, &[], &[ep_dummy()]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_set_tcb_wrong_type");
        let tcb = make_tcb();
        check(!is_err(tcb), "vtx_vcpu_tcb_create");

        // 3) I/O port range: issue an IOPort cap, Enable/DisableIOPort within range.
        let iop = free_slot_from(64);
        let r = invoke_caps(CAP_IO_PORT_CONTROL, X86_IOPORT_CONTROL_ISSUE,
            &[0x3f8, 0x3ff, iop, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == 0, "vtx_ioport_issue");
        mark_slot(iop);
        let r = invoke_caps(vcpu, X86_VCPU_ENABLE_IOPORT, &[0x3f8, 0x3ff], &[iop]);
        if vtx_host { check(r == 0, "vtx_vcpu_enable_ioport"); }
        else { check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_enable_ioport_no_vtx_illegal"); }
        let r = invoke_caps(vcpu, X86_VCPU_ENABLE_IOPORT, &[0x300, 0x3ff], &[iop]);
        check(r == SE_INVALID_ARGUMENT, "vtx_vcpu_enable_ioport_out_of_range");
        let r = invoke_caps(vcpu, X86_VCPU_DISABLE_IOPORT, &[0x3f8, 0x3ff], &[]);
        if vtx_host { check(r == 0, "vtx_vcpu_disable_ioport"); }
        else { check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_disable_ioport_no_vtx_illegal"); }

        // 3b) seL4 VCPU_Read/WriteVMCS whitelist + fixed bits.
        // Unlisted control/guest fields are IllegalOperation.
        let r = invoke_caps(vcpu, X86_VCPU_WRITE_VMCS, &[0x4006, 1], &[]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_write_vmcs_unlisted_control");
        let r = invoke_caps(vcpu, X86_VCPU_READ_VMCS, &[0x4006], &[]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_read_vmcs_unlisted_control");
        // CR0_MASK write forces the kernel-owned bits (CD|NW|reserved).
        let r = invoke_caps(vcpu, X86_VCPU_WRITE_VMCS, &[0x6000, 0], &[]);
        if vtx_host {
            check(r == 0, "vtx_vcpu_write_cr0_mask");
            let r = invoke_caps(vcpu, X86_VCPU_READ_VMCS, &[0x6000], &[]);
            check(r == 0 && (cur_mr(0) & ((1 << 30) | (1 << 29))) == ((1 << 30) | (1 << 29)),
                  "vtx_vcpu_cr0_mask_kernel_owned_bits");
            // Guest CR0 write goes through applyFixedBits (PE/PG allowed with
            // unrestricted guest; CR0 fixed bits enforced).
            let r = invoke_caps(vcpu, X86_VCPU_WRITE_VMCS, &[0x6800, 0x8000_0030], &[]);
            check(r == 0, "vtx_vcpu_write_guest_cr0");
            let r = invoke_caps(vcpu, X86_VCPU_READ_VMCS, &[0x681e], &[]);
            check(r == 0 && cur_mr(0) == 0x1234, "vtx_vcpu_read_vmcs_after_writes");
        } else {
            check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_write_cr0_mask_no_vtx_illegal");
        }

        // 4) TCB_SetEPTRoot requires a mapped (ASID-assigned) EPT PML4 extra cap.
        // seL4: an EPT PML4 without an ASID (not assigned via ASIDPoolAssign)
        // is rejected with IllegalOperation.
        let ept_unm = retype(ut, OT_X86_EPT_PML4, 12, 1);
        check(!is_err(ept_unm), "vtx_ept_unmapped_retype");
        let r = invoke_caps(tcb, X86_TCB_SET_EPT_ROOT, &[], &[ept_unm]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_tcb_set_ept_root_unmapped_rejected");
        let r = invoke_caps(tcb, X86_TCB_SET_EPT_ROOT, &[], &[ept]);
        if vtx_host { check(r == 0, "vtx_tcb_set_ept_root"); }
        else { check(r == SE_ILLEGAL_OPERATION || r == 0, "vtx_tcb_set_ept_root_no_vtx"); }
        let r = invoke_caps(tcb, X86_TCB_SET_EPT_ROOT, &[], &[ep_dummy()]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_tcb_set_ept_root_bad_cap");

        let _ = invoke_caps(vcpu, X86_VCPU_SET_TCB, &[], &[tcb]);
    }

    // 5) IOMMU I/O page table object type can be retyped; Map/Unmap have the
    //    real seL4 decode checks (not an empty success).
    let iopt = retype(ut, OT_X86_IO_PAGE_TABLE, 12, 1);
    check(!is_err(iopt), "vtx_io_page_table_retype");
    if !is_err(iopt) {
        // Map without an extra cap / args -> TruncatedMessage.
        let r = invoke_caps(iopt, X86_IOPAGETABLE_MAP, &[0x1000], &[]);
        check(r == SE_TRUNCATED_MESSAGE, "vtx_iopt_map_truncated");
        // Map with a wrong-type extra cap -> InvalidCapability(0).
        let r = invoke_caps(iopt, X86_IOPAGETABLE_MAP, &[0x1000], &[ep_dummy()]);
        check(r == SE_INVALID_CAPABILITY, "vtx_iopt_map_bad_iospace");
        // Unmap on an unmapped table: succeeds, leaves the cap unmapped.
        let r = invoke0(iopt, X86_IOPAGETABLE_UNMAP);
        check(r == 0, "vtx_iopt_unmap_unmapped");
        // Unmap with a derived copy alive -> RevokeFirst (final cap required).
        let iopt_copy = cap_copy(iopt, ALL_RIGHTS);
        check(!is_err(iopt_copy), "vtx_iopt_copy");
        let r = invoke0(iopt, X86_IOPAGETABLE_UNMAP);
        check(r == SE_REVOKE_FIRST, "vtx_iopt_unmap_nonfinal_revoke_first");
        let _ = cap_delete(iopt_copy);
    }

    // 5b) EPT PDPT/PD/PT table objects: retype and map a PDPT into the EPT PML4
    //     at GPA 0 (the PML4 index 0 covers 512 GiB, naturally aligned).
    let pdpt = retype(ut, OT_X86_EPT_PDPT, 12, 1);
    check(!is_err(pdpt), "vtx_ept_pdpt_retype");
    if !is_err(pdpt) && !is_err(ept) {
        // PML4 index 1 => GPA 512 GiB (naturally aligned to a PDPT slot).
        let r = invoke_caps(pdpt, X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
        check(r == 0, "vtx_ept_pdpt_map");
        // seL4: the mapped cap is written back; mapping it again (already
        // mapped) returns InvalidCapability(0).
        let r = invoke_caps(pdpt, X86_EPTPDPT_MAP, &[2u64 << 39, 0], &[ept]);
        check(r == SE_INVALID_CAPABILITY, "vtx_ept_pdpt_map_twice_rejected");
        let r = invoke_caps(pdpt, X86_EPTPDPT_UNMAP, &[], &[]);
        check(r == 0, "vtx_ept_pdpt_unmap");
        // After unmap it is unmapped again: a second unmap returns
        // InvalidCapability (not mapped), and remap succeeds.
        let r = invoke_caps(pdpt, X86_EPTPDPT_UNMAP, &[], &[]);
        check(r == SE_INVALID_CAPABILITY, "vtx_ept_pdpt_unmap_twice_rejected");
        let r = invoke_caps(pdpt, X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
        check(r == 0, "vtx_ept_pdpt_remap");
        // Deleting the table cap while mapped detaches it (no dangling parent
        // entry): a fresh PDPT can then be mapped at the same GPA.
        let pdpt2 = retype(ut, OT_X86_EPT_PDPT, 12, 1);
        check(!is_err(pdpt2), "vtx_ept_pdpt2_retype");
        let r = invoke_caps(pdpt2, X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
        check(r == SE_DELETE_FIRST, "vtx_ept_pdpt_map_over_existing_rejected");
        let _ = cap_delete(pdpt);
        let r = invoke_caps(pdpt2, X86_EPTPDPT_MAP, &[1u64 << 39, 0], &[ept]);
        check(r == 0, "vtx_ept_pdpt_map_after_destroy");
    }

    // 5c) VCPU ReadMSR / WriteMSR are only defined for 64-bit guests; a valid
    //     VCPU accepts LSTAR and returns the value.
    if !is_err(vcpu) {
        let r = invoke_caps(vcpu, X86_VCPU_WRITE_MSR, &[0xc000_0082, 0xdead_beef], &[]);
        if vtx_host { check(r == 0, "vtx_vcpu_write_msr"); }
        else { check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_write_msr_no_vtx_illegal"); }
        let r = invoke_caps(vcpu, X86_VCPU_READ_MSR, &[0xc000_0082], &[]);
        if vtx_host { check(r == 0, "vtx_vcpu_read_msr"); }
        // Unsupported MSR -> IllegalOperation.
        let r = invoke_caps(vcpu, X86_VCPU_WRITE_MSR, &[0x1234, 0], &[]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_vcpu_write_msr_bad");
    }

    // 5d) SYS_VM_ENTER ABI (vmenter.h): bind the VCPU to our own TCB and enter
    //     with an unconfigured guest -> VM-entry failure reports msgInfo label
    //     1 (FAULT) with MR3/MR4 = -1 (MAX) and MR0..2 echoing RIP/ppc/intinfo.
    if !is_err(vcpu) && vtx_host {
        let r = invoke_caps(vcpu, X86_VCPU_SET_TCB, &[], &[SELF_TCB]);
        check(r == 0, "vtx_vcpu_set_tcb_self");
        for i in 0..25 { *((ipc_buf() as *mut u64).add(IPC_W_MSG + i)) = 0; }
        let o = syscall_raw(-32, 0, mi_new(0, 0, 0, 3),
            [0x1000, 0, 0, 0], 0, 0);
        note_out(o);
        check(mi_label(o.info) == 1, "vtx_vmenter_msg_info_fault");
        check(cur_mr(0) == 0x1000, "vtx_vmenter_mr0_guest_rip");
        check((cur_mr(3) == u64::MAX && cur_mr(4) == u64::MAX)
              || cur_mr(3) != 0, "vtx_vmenter_fault_reason_present");
        // Exit length/GPA fields are at MR5/MR6 (vmenter.h ordering).
        check(cur_mr(5) == 0, "vtx_vmenter_mr5_instruction_len");
    }

    // 5e) seL4 x86 IRQControl: X86IRQIssueIRQHandlerIOAPIC / MSI.
    //     libsel4 layout: [index, depth, ioapic/pci_bus, pin/dev, level/func,
    //     polarity/handle, irq] with the destination CNode as extra cap.
    let d_io = free_slot_from(64);
    let r = invoke_caps(IRQCONTROL_SLOT, 63,
        &[d_io, ROOT_DEPTH, 0, 9, 1, 0, 8], &[SELF_CNODE]);
    check(r == 0, "vtx_irq_issue_ioapic");
    if r == 0 { mark_slot(d_io); }
    // Out-of-range IOAPIC / pin / level -> RangeError.
    let d_bad = free_slot_from(64);
    let r = invoke_caps(IRQCONTROL_SLOT, 63,
        &[d_bad, ROOT_DEPTH, 1, 9, 1, 0, 9], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_ioapic_bad_ioapic");
    let r = invoke_caps(IRQCONTROL_SLOT, 63,
        &[d_bad, ROOT_DEPTH, 0, 24, 1, 0, 10], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_ioapic_bad_pin");
    let r = invoke_caps(IRQCONTROL_SLOT, 63,
        &[d_bad, ROOT_DEPTH, 0, 11, 2, 0, 11], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_ioapic_bad_level");
    // irq arg is relative to irq_user_min=16: valid range is 0..=107 (seL4
    // pc99 PIC_IRQ_LINES=16).
    let r = invoke_caps(IRQCONTROL_SLOT, 63,
        &[d_bad, ROOT_DEPTH, 0, 12, 1, 0, 108], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_ioapic_bad_irq_range");
    // MSI: PCI bus/dev/func range validation, then issuance.
    let r = invoke_caps(IRQCONTROL_SLOT, 64,
        &[d_bad, ROOT_DEPTH, 256, 0, 0, 1, 20], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_msi_bad_bus");
    let r = invoke_caps(IRQCONTROL_SLOT, 64,
        &[d_bad, ROOT_DEPTH, 0, 32, 0, 1, 20], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_msi_bad_dev");
    let r = invoke_caps(IRQCONTROL_SLOT, 64,
        &[d_bad, ROOT_DEPTH, 0, 0, 8, 1, 20], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_msi_bad_func");
    let r = invoke_caps(IRQCONTROL_SLOT, 64,
        &[d_bad, ROOT_DEPTH, 0, 1, 0, 1, 20], &[SELF_CNODE]);
    check(r == 0, "vtx_irq_issue_msi");
    if r == 0 { mark_slot(d_bad); }
    // irq argument outside 0..=irq_user_max-irq_user_min (107) -> RangeError.
    let d_t = free_slot_from(64);
    let r = invoke_caps(IRQCONTROL_SLOT, 63, &[d_t, ROOT_DEPTH, 0, 7, 1, 0, 108], &[SELF_CNODE]);
    check(r == SE_RANGE_ERROR, "vtx_irq_issue_irq_out_of_range");

    // 5f) IOPort range enforcement (A29): an IOPort cap only permits its own
    //     [first, last] range; issuing an overlapping range -> RevokeFirst;
    //     last < first -> InvalidArgument.
    let iop2 = free_slot_from(64);
    let r = invoke_caps(CAP_IO_PORT_CONTROL, X86_IOPORT_CONTROL_ISSUE,
        &[0x2f8, 0x2ff, iop2, ROOT_DEPTH], &[SELF_CNODE]);
    check(r == 0, "vtx_ioport_issue_2");
    if r == 0 {
        mark_slot(iop2);
        // in-range 8-bit read succeeds and returns a value.
        let r = invoke_caps(iop2, X86_IOPORT_IN8, &[0x2f8], &[]);
        check(r == 0, "vtx_ioport_in8_in_range");
        // out of range (inside the other cap's range) must be IllegalOperation.
        let r = invoke_caps(iop2, X86_IOPORT_IN8, &[0x3f8], &[]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_ioport_in8_out_of_range");
        let r = invoke_caps(iop2, X86_IOPORT_OUT8, &[0x3f8, 0x41], &[]);
        check(r == SE_ILLEGAL_OPERATION, "vtx_ioport_out8_out_of_range");
        // An overlapping issue must be rejected with RevokeFirst.
        let d_over = free_slot_from(64);
        let r = invoke_caps(CAP_IO_PORT_CONTROL, X86_IOPORT_CONTROL_ISSUE,
            &[0x2fc, 0x300, d_over, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_REVOKE_FIRST, "vtx_ioport_issue_overlap_revoke_first");
        // last < first -> InvalidArgument(1).
        let r = invoke_caps(CAP_IO_PORT_CONTROL, X86_IOPORT_CONTROL_ISSUE,
            &[0x300, 0x2f8, d_over, ROOT_DEPTH], &[SELF_CNODE]);
        check(r == SE_INVALID_ARGUMENT, "vtx_ioport_issue_reversed_invalid");
    }

    // 6) Domain/IRQ global state: issuing an already-active IRQ -> RevokeFirst.
    let d1 = free_slot_from(64);
    let r = invoke_caps(IRQCONTROL_SLOT, 63, &[d1, ROOT_DEPTH, 0, 6, 1, 0, 6], &[SELF_CNODE]);
    check(r == 0, "vtx_irq_issue_6");
    if r == 0 { mark_slot(d1); }
    let d2 = free_slot_from(64);
    let r = invoke_caps(IRQCONTROL_SLOT, 63, &[d2, ROOT_DEPTH, 0, 6, 1, 0, 6], &[SELF_CNODE]);
    check(r == SE_REVOKE_FIRST, "vtx_irq_issue_active_revoke_first");
    if r == 0 { mark_slot(d2); }
}
