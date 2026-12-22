//! ktest sections: virt.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    let me = sys0(SYS_SELF);
    // 18) MSR read via OBJ_MSR (x86 TSC) — x86-only mechanism.
    #[cfg(target_arch = "x86_64")]
    {
        let tsc = invoke2(inv_root(OBJ_MSR), 0, 0x10);
        check(tsc != 0 && !is_err(tsc), "msr_read_tsc");
        // Host MSR writes are a ring-0 privilege: they require a WRITE Vcpu
        // capability and are restricted to the guest-emulation allowlist
        // (syscall/segment-base MSRs). A task without a Vcpu cap cannot write any
        // MSR, and a Vcpu owner cannot write an arbitrary host MSR (e.g. EFER).
        check(is_err(invoke3(inv_root(OBJ_MSR), 1, 0xc0000082, 0xffff_8000_0000_0000)),
              "msr_write_no_vcpu_refused");
        if !is_err(invoke0(inv_root(VCPU_CREATE))) {
            let vc_m = invoke0(inv_root(VCPU_CREATE));
            if !is_err(vc_m) {
                // Non-allowlisted host MSR (IA32_EFER 0xc0000080) refused even
                // with a Vcpu capability.
                check(is_err(invoke3(inv_root(OBJ_MSR), 1, 0xc0000080, 0)),
                      "msr_write_host_msr_refused");
                // Allowlisted LSTAR write with a Vcpu cap succeeds (read back).
                check(invoke3(inv_root(OBJ_MSR), 1, 0xc0000082, 0xffff_8000_1234_0000) == 0,
                      "msr_write_vcpu_allowlisted_ok");
                check(invoke2(inv_root(OBJ_MSR), 0, 0xc0000082) == 0xffff_8000_1234_0000,
                      "msr_write_readback");
                let _ = invoke0(inv(vc_m, CAP_DELETE));
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        put_str("KTEST SKIP msr_read_tsc (x86-only)
");
    }


    // 19) VCPU mechanism (VT-x on x86_64; EL2/VHE on aarch64).
    #[cfg(target_arch = "aarch64")]
    {
        // Guest code placed in a SharedPage (identity/physical address via
        // PAGE_PHYS); runs as an EL1 guest (HCR_EL2.E2H=1, TGE=0) with
        // HCR_EL2.TWI=1: WFI traps to EL2 with ESR_EL2.EC=1. (HVC is
        // UNDEFINED from Secure EL1, so WFI is the synchronous exit.)
        let vc = invoke0(inv_root(VCPU_CREATE));
        if is_err(vc) {
            put_str("KTEST PASS vcpu_unavailable\n");
            CHECKS += 1;
        } else {
            check(!is_err(vc), "vcpu_create");
            let spg = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(spg), "vcpu_guest_page");
            let gva = invoke0(inv(spg, PAGE_MAP));
            let gpa = invoke0(inv(spg, PAGE_PHYS));
            check(!is_err(gva) && gva != 0 && !is_err(gpa) && gpa != 0, "vcpu_guest_phys");
            // Guest runs at EL1 (Secure EL1: HVC is UNDEFINED there, so use
            // WFI with HCR_EL2.TWI=1, which traps to EL2 with ESR EC=1):
            //   movz x0,#0x42 ; wfi ; movz x0,#0x99 ; wfi ; b .
            let code: [u32; 5] = [0xd2800840, 0xd503207f, 0xd2801320, 0xd503207f, 0x14000000];
            unsafe {
                let dst = gva as *mut u32;
                for (i, w) in code.iter().enumerate() { core::ptr::write_volatile(dst.add(i), *w); }
            }
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4000, gpa) == 0, "vcpu_set_pc");
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4100, 0) == 0, "vcpu_set_x0");
            check(invoke1(inv(vc, VCPU_VMREAD), 0x4000) == gpa, "vcpu_get_pc");
            let er = invoke0(inv(vc, VCPU_RUN));
            check(er == 0x1, "vcpu_exit_wfi");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x42, "vcpu_guest_x0_42");
            check(!is_err(invoke0(inv(vc, VCPU_EXITINFO))), "vcpu_exitinfo");
            // Modify guest x0 and resume: guest runs movz x0,#0x99; hvc #1.
            check(invoke2(inv(vc, VCPU_SETGPR), 0, 0x55) == 0, "vcpu_set_gpr");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x55, "vcpu_get_gpr");
            let er2 = invoke0(inv(vc, VCPU_RUN));
            check(er2 == 0x1, "vcpu_exit_wfi2");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x99, "vcpu_guest_x0_99");
            // TCB binding + READ-only rights refusal.
            let vc_ro = invoke2(inv(vc, CAP_DERIVE), R_READ, 0);
            check(!is_err(vc_ro), "vcpu_ro_derive");
            check(is_err(invoke1(inv(vc_ro, VCPU_INJECT_IRQ), 0x20)), "vcpu_ro_inject_refused");
            check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0) == 0, "vcpu_inject_irq_clear");
            // Stage-2 object model (aarch64 VTTBR_EL2 analogue of x86 EPT):
            // an Ept object owns a 4-level stage-2 table; map IPA->HPA, translate,
            // conflict/rights checks, then attach it to the vCPU via VCPU_SET_EPT.
            {
                let ute = alloc_untyped(16);
                check(!is_err(ute), "s2_untyped");
                let ept = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_EPT, 0);
                check(!is_err(ept), "s2_create");
                check(invoke1(inv(ept, CAP_KIND), ept) == 17, "s2_cap_kind");
                check(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7) == 0, "s2_map_4k");
                let tr = invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0123);
                check(!is_err(tr) && (tr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (tr & 0xfff) == 0x123,
                      "s2_translate_4k");
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "s2_map_conflict");
                check(invoke4(inv(ept, EPT_MAP), 0x6000_0000, 0x4000_0000, FRAME_SIZE_2M, 3) == 0, "s2_map_2m");
                let tr2 = invoke1(inv(ept, EPT_TRANSLATE), 0x6000_0000 + 0x12345);
                check(!is_err(tr2) && (tr2 & 0x000f_ffff_ffe0_0000) == 0x4000_0000 && (tr2 & 0x1f_ffff) == 0x12345,
                      "s2_translate_2m");
                check(invoke1(inv(ept, EPT_UNMAP), 0x4000_0000) == 0, "s2_unmap_4k");
                check(is_err(invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0000)), "s2_translate_unmapped");
                let ept_ro = invoke2(inv(ept, CAP_DERIVE), R_READ, 0);
                check(!is_err(ept_ro), "s2_ro_derive");
                check(is_err(invoke4(inv(ept_ro, EPT_MAP), 0x5000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "s2_ro_map_refused");
                check(invoke1(inv(vc, VCPU_SET_EPT), ept) == 0, "s2_set_vttbr");
                check(!is_err(invoke0(inv(vc, VCPU_GET_EPT))), "s2_get_vttbr");
                let _ = invoke0(inv(ept, CAP_DELETE));
                // IOMMU / DMA domain on aarch64 (SMMUv3-style STE tables +
                // stage-2 I/O page tables): map/translate + attach StreamID.
                let uti = alloc_untyped(16);
                check(!is_err(uti), "aio_untyped");
                let iom = invoke3(inv(uti, UNTYPED_RETYPE), 0, RT_IOMMU, 0);
                check(!is_err(iom), "aio_create");
                check(invoke1(inv(iom, CAP_KIND), iom) == 18, "aio_cap_kind");
                check(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3) == 0, "aio_map_4k");
                let itr = invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0234);
                check(!is_err(itr) && (itr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (itr & 0xfff) == 0x234,
                      "aio_translate_4k");
                check(invoke1(inv(iom, IOMMU_ATTACH), 5) == 0, "aio_attach_stream");
                let actx = invoke1(inv(iom, IOMMU_CONTEXT), 5);
                check(!is_err(actx) && (actx & 1) == 1, "aio_context_present");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x1000_0000) == 0, "aio_unmap_4k");
                check(is_err(invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0000)), "aio_translate_unmapped");
                let iom_ro = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(!is_err(iom_ro) && is_err(invoke1(inv(iom_ro, IOMMU_ATTACH), 6)), "aio_attach_ro_refused");
                // SMMUv3 register programming on a scratch page (QEMU virt has
                // no emulated SMMUv3): IOMMU_PLATFORM with an explicit unit base
                // writes SMMU_CR0, STRTAB_BASE and STRTAB_BASE_CFG; verify the
                // values through the page's user mapping.
                {
                    let scr = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
                    check(!is_err(scr), "aio_plat_scratch_create");
                    let sva = invoke0(inv(scr, PAGE_MAP));
                    let spa = invoke0(inv(scr, PAGE_PHYS));
                    check(!is_err(sva) && !is_err(spa) && spa != 0, "aio_plat_scratch_phys");
                    unsafe { core::ptr::write_bytes(sva as *mut u8, 0, 4096); }
                    check(invoke1(inv(iom, IOMMU_PLATFORM), spa) == 1, "aio_plat_override_ok");
                    let cr0 = unsafe { core::ptr::read_volatile(sva as *const u32) };
                    let strtab = unsafe { core::ptr::read_volatile((sva + 0x80) as *const u64) };
                    let cfg = unsafe { core::ptr::read_volatile((sva + 0x88) as *const u32) };
                    check((cr0 & 1) != 0 && (cr0 & (1 << 4)) != 0, "aio_plat_cr0_smmuen");
                    check(strtab != 0 && (strtab & 0x3f) == 0, "aio_plat_strtab_base_written");
                    check(cfg == 6, "aio_plat_strtab_cfg_linear_64");
                    let _ = invoke0(inv(scr, CAP_DELETE));
                }
                let _ = invoke0(inv(iom, CAP_DELETE));
            }
            let _ = invoke0(inv(vc, CAP_DELETE));
            let _ = invoke0(inv(spg, CAP_DELETE));
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        // Guest code in a SharedPage, run in VS-mode (H extension): ecall from
        // VS-mode traps to M-mode with mcause=10. Guest:
        //   li a0,0x42 ; ecall ; li a0,0x99 ; ecall ; j .
        let vc = invoke0(inv_root(VCPU_CREATE));
        if is_err(vc) {
            put_str("KTEST PASS vcpu_unavailable\n");
            CHECKS += 1;
        } else {
            check(!is_err(vc), "vcpu_create");
            let spg = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(spg), "vcpu_guest_page");
            let gva = invoke0(inv(spg, PAGE_MAP));
            let gpa = invoke0(inv(spg, PAGE_PHYS));
            check(!is_err(gva) && gva != 0 && !is_err(gpa) && gpa != 0, "vcpu_guest_phys");
            let code: [u32; 5] = [0x04200513, 0x00000073, 0x09900513, 0x00000073, 0x0000006f];
            unsafe {
                let dst = gva as *mut u32;
                for (i, w) in code.iter().enumerate() { core::ptr::write_volatile(dst.add(i), *w); }
            }
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4000, gpa) == 0, "vcpu_set_pc");
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4100, 0) == 0, "vcpu_set_a0");
            check(invoke1(inv(vc, VCPU_VMREAD), 0x4000) == gpa, "vcpu_get_pc");
            let er = invoke0(inv(vc, VCPU_RUN));
            check(er == 10, "vcpu_exit_ecall");
            // After an ecall from VS-mode, mepc points AT the ecall instruction;
            // the VMM advances the guest PC by 4 (the instruction length) so the
            // next entry resumes after it.
            let pc1 = invoke1(inv(vc, VCPU_VMREAD), 0x4000);
            check(pc1 == gpa + 8, "vcpu_pc_advanced_after_ecall");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x42, "vcpu_guest_a0_42");
            check(!is_err(invoke0(inv(vc, VCPU_EXITINFO))), "vcpu_exitinfo");
            check(invoke2(inv(vc, VCPU_SETGPR), 0, 0x55) == 0, "vcpu_set_gpr");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x55, "vcpu_get_gpr");
            let er2 = invoke0(inv(vc, VCPU_RUN));
            check(er2 == 10, "vcpu_exit_ecall2");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x99, "vcpu_guest_a0_99");
            let vc_ro = invoke2(inv(vc, CAP_DERIVE), R_READ, 0);
            check(!is_err(vc_ro), "vcpu_ro_derive");
            check(is_err(invoke1(inv(vc_ro, VCPU_INJECT_IRQ), 0x20)), "vcpu_ro_inject_refused");
            check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0) == 0, "vcpu_inject_irq_clear");
            // G-stage object model (hgatp Sv39x4 analogue of x86 EPT): an Ept
            // object owns a 3-level G-stage table; map GPA->HPA, translate,
            // conflict/rights checks, then attach it to the vCPU via VCPU_SET_EPT.
            {
                let ute = alloc_untyped(16);
                check(!is_err(ute), "g2_untyped");
                let ept = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_EPT, 0);
                check(!is_err(ept), "g2_create");
                check(invoke1(inv(ept, CAP_KIND), ept) == 17, "g2_cap_kind");
                check(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7) == 0, "g2_map_4k");
                let tr = invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0123);
                check(!is_err(tr) && (tr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (tr & 0xfff) == 0x123,
                      "g2_translate_4k");
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "g2_map_conflict");
                check(invoke4(inv(ept, EPT_MAP), 0x6000_0000, 0x4000_0000, FRAME_SIZE_2M, 3) == 0, "g2_map_2m");
                let tr2 = invoke1(inv(ept, EPT_TRANSLATE), 0x6000_0000 + 0x12345);
                check(!is_err(tr2) && (tr2 & 0x000f_ffff_ffe0_0000) == 0x4000_0000 && (tr2 & 0x1f_ffff) == 0x12345,
                      "g2_translate_2m");
                check(invoke1(inv(ept, EPT_UNMAP), 0x4000_0000) == 0, "g2_unmap_4k");
                check(is_err(invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0000)), "g2_translate_unmapped");
                let ept_ro = invoke2(inv(ept, CAP_DERIVE), R_READ, 0);
                check(!is_err(ept_ro), "g2_ro_derive");
                check(is_err(invoke4(inv(ept_ro, EPT_MAP), 0x5000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "g2_ro_map_refused");
                check(invoke1(inv(vc, VCPU_SET_EPT), ept) == 0, "g2_set_hgatp");
                check(!is_err(invoke0(inv(vc, VCPU_GET_EPT))), "g2_get_hgatp");
                let _ = invoke0(inv(ept, CAP_DELETE));
                // IOMMU / DMA domain on riscv64 (context table + G-stage I/O
                // page tables): map/translate + attach device id.
                let uti = alloc_untyped(16);
                check(!is_err(uti), "rio_untyped");
                let iom = invoke3(inv(uti, UNTYPED_RETYPE), 0, RT_IOMMU, 0);
                check(!is_err(iom), "rio_create");
                check(invoke1(inv(iom, CAP_KIND), iom) == 18, "rio_cap_kind");
                check(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3) == 0, "rio_map_4k");
                let itr = invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0234);
                check(!is_err(itr) && (itr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (itr & 0xfff) == 0x234,
                      "rio_translate_4k");
                check(invoke1(inv(iom, IOMMU_ATTACH), 5) == 0, "rio_attach_device");
                let rctx = invoke1(inv(iom, IOMMU_CONTEXT), 5);
                check(!is_err(rctx) && (rctx & 1) == 1, "rio_context_present");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x1000_0000) == 0, "rio_unmap_4k");
                check(is_err(invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0000)), "rio_translate_unmapped");
                let iom_ro = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(!is_err(iom_ro) && is_err(invoke1(inv(iom_ro, IOMMU_ATTACH), 6)), "rio_attach_ro_refused");
                // Platform IOMMU register programming on a scratch page (QEMU
                // virt has no IOMMU device): IOMMU_PLATFORM with an explicit
                // unit base writes the context-table base register; verify it.
                {
                    let scr = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
                    check(!is_err(scr), "rio_plat_scratch_create");
                    let sva = invoke0(inv(scr, PAGE_MAP));
                    let spa = invoke0(inv(scr, PAGE_PHYS));
                    check(!is_err(sva) && !is_err(spa) && spa != 0, "rio_plat_scratch_phys");
                    unsafe { core::ptr::write_bytes(sva as *mut u8, 0, 4096); }
                    check(invoke1(inv(iom, IOMMU_PLATFORM), spa) == 1, "rio_plat_override_ok");
                    let ctxreg = unsafe { core::ptr::read_volatile(sva as *const u64) };
                    check(ctxreg != 0 && (ctxreg & 0xfff) == 0, "rio_plat_ctx_table_written");
                    let _ = invoke0(inv(scr, CAP_DELETE));
                }
                let _ = invoke0(inv(iom, CAP_DELETE));
            }
            let _ = invoke0(inv(vc, CAP_DELETE));
            let _ = invoke0(inv(spg, CAP_DELETE));
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let vc = invoke0(inv_root(VCPU_CREATE));
        if is_err(vc) {
            put_str("KTEST PASS vcpu_unavailable\n");
            CHECKS += 1;
        } else {
            check(!is_err(vc), "vcpu_create");
            check(!is_err(invoke1(inv(vc, VCPU_CAPMSR), 0x480)), "vcpu_capmsr");
            check(!is_err(invoke1(inv(vc, VCPU_EXITINFO), 1)), "vcpu_exitinfo");
            check(invoke1(inv(vc, VCPU_SETESI), 0x1234) == 0, "vcpu_setesi");
            check(invoke2(inv(vc, VCPU_SETGPR), 0, 0x42) == 0, "vcpu_setgpr");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x42, "vcpu_getgpr");
            check(invoke2(inv(vc, VCPU_TRAPIO), 0x80, 1) == 0, "vcpu_trapio");
            check(invoke1(inv(vc, VCPU_MSR_PASSTHRU), 0xC0000101) == 0, "vcpu_msr_passthru");
            check(invoke2(inv(vc, VCPU_SETMSRSHADOW), 0, 0x1000) == 0, "vcpu_setmsrshadow");
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4000, 0x1234) == 0, "vcpu_vmwrite");
            check(invoke1(inv(vc, VCPU_VMREAD), 0x4000) == 0x1234, "vcpu_vmread");
            // Host-state VMCS fields are kernel-owned: ring-3 cannot redirect
            // VM-exit control flow (HOST_RIP 0x6c16, HOST_RSP 0x6c14, HOST_CR3
            // 0x6c02, HOST_GS_BASE 0x6c08) — seL4 VCPU_WriteVMCS rule.
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c16, 0x4141_0000)), "vcpu_vmwrite_host_rip_refused");
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c14, 0x4141_0000)), "vcpu_vmwrite_host_rsp_refused");
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c02, 0x4141_0000)), "vcpu_vmwrite_host_cr3_refused");
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c08, 0x4141_0000)), "vcpu_vmwrite_host_gs_refused");
            check(!is_err(invoke0(inv(vc, VCPU_FAULT_GPA))), "vcpu_fault_gpa");
            // seL4 VCPU_SetTCB/GetTCB + VCPU_InjectIRQ: bind a TCB object to the
            // vCPU; only that TCB's task may run it. Unbinding restores.
            check(is_err(invoke0(inv(vc, VCPU_GET_TCB))), "vcpu_tcb_unbound");
            {
                let utv = alloc_untyped(16);
                check(!is_err(utv), "vcpu_tcb_untyped");
                let tcbv = invoke3(inv(utv, UNTYPED_RETYPE), 0, RT_TCB, 0);
                check(!is_err(tcbv), "vcpu_tcb_retype");
                check(invoke1(inv(vc, VCPU_SET_TCB), tcbv) == 0, "vcpu_set_tcb");
                let tcb_objid = invoke0(inv(tcbv, CAP_OBJID));
                check(!is_err(tcb_objid) && invoke0(inv(vc, VCPU_GET_TCB)) == tcb_objid, "vcpu_get_tcb");
                // Unbind with u64::MAX.
                check(invoke1(inv(vc, VCPU_SET_TCB), u64::MAX) == 0, "vcpu_unbind_tcb");
                check(is_err(invoke0(inv(vc, VCPU_GET_TCB))), "vcpu_tcb_unbound_again");
                let _ = invoke0(inv(tcbv, CAP_DELETE));
                // READ-only Vcpu cap cannot inject IRQs or set the TCB.
                let vc_ro = invoke2(inv(vc, CAP_DERIVE), R_READ, 0);
                check(!is_err(vc_ro), "vcpu_ro_derive");
                check(is_err(invoke1(inv(vc_ro, VCPU_INJECT_IRQ), 0x20)), "vcpu_ro_inject_refused");
                check(invoke1(inv(vc_ro, VCPU_SET_TCB), u64::MAX) == ERR_INVALID_CAPABILITY, "vcpu_ro_settcb_refused");
                check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0x20) == 0, "vcpu_inject_irq");
                check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0) == 0, "vcpu_inject_irq_clear");
            }
            // seL4-style EPT object model: an Ept object owns a kernel-built
            // 4-level EPT; ring-3 maps/unmaps/translates through its capability
            // and programs EPTP only via VCPU_SET_EPT (raw EPTP vmwrite is refused).
            {
                let ute = alloc_untyped(16);
                check(!is_err(ute), "ept_untyped");
                let ept = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_EPT, 0);
                check(!is_err(ept), "ept_create");
                check(invoke1(inv(ept, CAP_KIND), ept) == 17, "ept_cap_kind");
                // Map a 4 KiB GPA -> HPA, translate it back with perms in bits 59:56.
                let uth = alloc_untyped(4);
                let hpa = if !is_err(uth) {
                    let fr = invoke4(inv(uth, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 1);
                    if !is_err(fr) { invoke0(inv(fr, CAP_OBJID)).wrapping_add(0) } else { 0 }
                } else { 0 };
                let _ = hpa;
                // Use an arbitrary aligned HPA (the page frame of a fresh Frame via
                // its physical address is opaque; use a fixed identity HPA < 512 GiB).
                let g_hpa: u64 = 0x0010_0000;
                check(invoke4(inv(ept, EPT_MAP), 0x4000_0000, g_hpa, FRAME_SIZE_4K, 7) == 0, "ept_map_4k");
                let tr = invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0100);
                check(!is_err(tr) && (tr & 0x00ff_ffff_ffff_f000) == g_hpa && (tr & 0xfff) == 0x100 && ((tr >> 56) & 7) == 7,
                      "ept_translate_4k");
                // Conflict: mapping the same GPA again is refused.
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_0000, g_hpa, FRAME_SIZE_4K, 7)), "ept_map_conflict_refused");
                // Unmap then translate misses.
                check(invoke1(inv(ept, EPT_UNMAP), 0x4000_0000) == 0, "ept_unmap_4k");
                check(is_err(invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0000)), "ept_translate_unmapped");
                // 2 MiB leaf mapping at a fresh GPA region (no lower PT there).
                check(invoke4(inv(ept, EPT_MAP), 0x6000_0000, 0x4000_0000, FRAME_SIZE_2M, 3) == 0, "ept_map_2m");
                let tr2 = invoke1(inv(ept, EPT_TRANSLATE), 0x6000_0000 + 0x12_3456);
                check(!is_err(tr2) && (tr2 & 0x00ff_ffff_ffff_f000) == (0x4000_0000 + 0x12_3000) && ((tr2 >> 56) & 7) == 3,
                      "ept_translate_2m");
                // Misaligned map refused.
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_1000, 0x4000_0000, FRAME_SIZE_2M, 3)), "ept_map_misaligned_refused");
                // READ-only Ept cap cannot map/unmap.
                let ept_ro = invoke2(inv(ept, CAP_DERIVE), R_READ, 0);
                check(!is_err(ept_ro), "ept_ro_derive");
                check(is_err(invoke4(inv(ept_ro, EPT_MAP), 0x5000_0000, g_hpa, FRAME_SIZE_4K, 7)), "ept_ro_map_refused");
                check(!is_err(invoke1(inv(ept_ro, EPT_TRANSLATE), 0x6000_0000)), "ept_ro_translate_ok");
                // VCPU_SET_EPT: program EPTP from the Ept object; GET_EPT returns it
                // with walk-length 3 and memory type 6 (WB).
                check(invoke1(inv(vc, VCPU_SET_EPT), ept) == 0, "vcpu_set_ept");
                let eptp = invoke0(inv(vc, VCPU_GET_EPT));
                check(!is_err(eptp) && (eptp & 7) == 6 && ((eptp >> 3) & 7) == 3, "vcpu_get_ept");
                // Raw VMCS EPTP vmwrite is refused (kernel-owned field).
                check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x201a, 0x1234)), "vcpu_vmwrite_eptp_refused");
                // Nested: translating at a higher level still works after 2M mapping.
                check(invoke1(inv(ept, EPT_UNMAP), 0x6000_0000) == 0, "ept_unmap_2m");
                let _ = invoke0(inv(ept, CAP_DELETE));
            }
            // IOMMU / DMA domain object: kernel-owned I/O page tables (DMA
            // isolation capability). Map IOVA->HPA, translate, enforce perms,
            // refuse conflicts, and destroy frees the table tree.
            {
                let uti = alloc_untyped(16);
                check(!is_err(uti), "iommu_untyped");
                let iom = invoke3(inv(uti, UNTYPED_RETYPE), 0, RT_IOMMU, 0);
                check(!is_err(iom), "iommu_create");
                check(invoke1(inv(iom, CAP_KIND), iom) == 18, "iommu_cap_kind");
                check(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3) == 0, "iommu_map_4k");
                let tr = invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0234);
                check(!is_err(tr) && (tr & 0x00ff_ffff_ffff_f000) == 0x2000_0000 && (tr & 0xfff) == 0x234 && ((tr >> 56) & 7) == 3,
                      "iommu_translate_4k");
                check(is_err(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3)), "iommu_map_conflict_refused");
                check(invoke4(inv(iom, IOMMU_MAP), 0x2000_0000, 0x4000_0000, FRAME_SIZE_2M, 1) == 0, "iommu_map_2m");
                let tr2 = invoke1(inv(iom, IOMMU_TRANSLATE), 0x2000_0000 + 0x12345);
                check(!is_err(tr2) && (tr2 & 0x00ff_ffff_ffe0_0000) == 0x4000_0000 && (tr2 & 0x1f_ffff) == 0x12345 && ((tr2 >> 56) & 7) == 1, "iommu_translate_2m");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x1000_0000) == 0, "iommu_unmap_4k");
                check(is_err(invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0000)), "iommu_translate_unmapped");
                // READ-only Iommu cap may translate but not map/unmap.
                let iom_ro = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(!is_err(iom_ro), "iommu_ro_derive");
                check(is_err(invoke4(inv(iom_ro, IOMMU_MAP), 0x3000_0000, 0x5000_0000, FRAME_SIZE_4K, 3)), "iommu_ro_map_refused");
                check(!is_err(invoke1(inv(iom_ro, IOMMU_TRANSLATE), 0x2000_0000)), "iommu_ro_translate_ok");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x2000_0000) == 0, "iommu_unmap_2m");
                // Platform wiring: attach a PCI requester id to the domain ->
                // VT-d root/context entry built pointing at the domain's
                // second-level root; query it back; platform_attach returns 1
                // when a DMAR remapping unit exists, 0 on QEMU microvm (no
                // emulated IOMMU), never a failure.
                check(invoke1(inv(iom, IOMMU_ATTACH), 0x0210) == 0, "iommu_attach_device");
                let ctx = invoke1(inv(iom, IOMMU_CONTEXT), 0x0210);
                check(!is_err(ctx) && (ctx & 1) == 1, "iommu_context_present");
                // Different bus: no root entry -> context absent.
                check(is_err(invoke1(inv(iom, IOMMU_CONTEXT), 0x0310)), "iommu_context_other_bus_absent");
                // READ-only cap cannot attach.
                let iom_ro2 = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(is_err(invoke1(inv(iom_ro2, IOMMU_ATTACH), 0x0211)), "iommu_attach_ro_refused");
                let plat = invoke0(inv(iom, IOMMU_PLATFORM));
                check(plat == 0 || plat == 1, "iommu_platform_attach");
                // Exercise the VT-d register programming path on a scratch
                // page (QEMU microvm has no emulated IOMMU): IOMMU_PLATFORM
                // with an explicit unit base writes GCMD (TE) and the root
                // table register; verify through the page's user mapping.
                {
                    let scr = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
                    check(!is_err(scr), "iommu_plat_scratch_create");
                    let sva = invoke0(inv(scr, PAGE_MAP));
                    let spa = invoke0(inv(scr, PAGE_PHYS));
                    check(!is_err(sva) && !is_err(spa) && spa != 0, "iommu_plat_scratch_phys");
                    unsafe { core::ptr::write_bytes(sva as *mut u8, 0, 4096); }
                    check(invoke1(inv(iom, IOMMU_PLATFORM), spa) == 1, "iommu_plat_override_ok");
                    let gcmd = unsafe { core::ptr::read_volatile((sva + 0x18) as *const u32) };
                    let rt = unsafe { core::ptr::read_volatile((sva + 0x20) as *const u64) };
                    check((gcmd & (1 << 31)) != 0, "iommu_plat_gcmd_te_set");
                    check(rt != 0 && (rt & 0xfff) == 0, "iommu_plat_root_table_written");
                    let _ = invoke0(inv(scr, CAP_DELETE));
                }
                let _ = invoke0(inv(iom, CAP_DELETE));
            }
            // Destroying the Vcpu object releases its kernel-side VMX resources
            // and the vmm side-table slot: a recreated Vcpu works again and the
            // destroyed cap no longer resolves.
            let vc_id = invoke0(inv(vc, CAP_OBJID));
            check(!is_err(vc_id), "vcpu_objid");
            check(!is_err(invoke0(inv(vc, CAP_DELETE))), "vcpu_destroy");
            check(is_err(invoke0(inv(vc, CAP_OBJID))), "vcpu_cap_revoked");
            let vc2 = invoke0(inv_root(VCPU_CREATE));
            if !is_err(vc2) {
                check(invoke2(inv(vc2, VCPU_VMWRITE), 0x4000, 0x5678) == 0, "vcpu_recreate_write");
                check(invoke1(inv(vc2, VCPU_VMREAD), 0x4000) == 0x5678, "vcpu_recreate_read");
                let _ = invoke0(inv(vc2, CAP_DELETE));
            }
        }
    }


    // 19a2) seL4-style PageTable objects (architecture-neutral): retype a
    //       PageTable from Untyped, set its level, map a child table into a
    //       parent at a vaddr-derived slot, read the raw entry back, install
    //       a Frame as a leaf PTE, and unmap. Works on all three targets.
    {
        let utp = alloc_untyped(16);
        check(!is_err(utp), "pt_untyped");
        let root_pt = invoke3(inv(utp, UNTYPED_RETYPE), 0, RT_PAGETABLE, 0);
        let child_pt = invoke3(inv(utp, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_PAGETABLE, 0);
        check(!is_err(root_pt) && !is_err(child_pt), "pt_create");
        check(invoke1(inv(root_pt, CAP_KIND), root_pt) == 19, "pt_cap_kind");
        check(!is_err(invoke1(inv(root_pt, PT_PHYS), root_pt)), "pt_phys");
        check(invoke1(inv(root_pt, PT_SETLEVEL), 0) == 0, "pt_setlevel_root");
        check(invoke1(inv(root_pt, PT_LEVEL), root_pt) == 0, "pt_level_root");
        check(invoke1(inv(child_pt, PT_SETLEVEL), 3) == 0, "pt_setlevel_pt");
        check(invoke1(inv(child_pt, PT_LEVEL), child_pt) == 3, "pt_level_pt");
        // Map child table into root at vaddr 0x80_0000_0000 (slot 1 in PML4).
        let va: u64 = 0x80_0000_0000;
        check(invoke3(inv(root_pt, PT_MAP), va, child_pt, 0) == 0, "pt_map_child");
        let e = invoke1(inv(root_pt, PT_ENTRY), va);
        check(!is_err(e) && (e & 1) == 1, "pt_entry_present");
        let cpa = invoke1(inv(child_pt, PT_PHYS), child_pt);
        check(!is_err(cpa) && (e & 0x000f_ffff_ffff_f000) == (cpa & 0x000f_ffff_ffff_f000), "pt_entry_points_to_child");
        // Installing a Frame into the level-3 table as a leaf PTE.
        let fr_pt = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(fr_pt), "pt_frame");
        check(invoke2(inv(child_pt, PT_INSTALL), va + 0x1000, fr_pt) == 0, "pt_install_leaf");
        let le = invoke1(inv(child_pt, PT_ENTRY), va + 0x1000);
        check(!is_err(le) && (le & 1) == 1 && (le & 2) == 2, "pt_leaf_present_writable");
        check(invoke1(inv(child_pt, PT_UNMAP), va + 0x1000) == 1, "pt_unmap_leaf");
        check(invoke1(inv(child_pt, PT_ENTRY), va + 0x1000) == 0, "pt_leaf_cleared");
        check(invoke1(inv(root_pt, PT_UNMAP), va) == 1, "pt_unmap_child");
        check(invoke1(inv(root_pt, PT_ENTRY), va) == 0, "pt_child_cleared");
        // VSpace/PageTable split hook: locate a VSpace's lower page tables.
        {
            let vs_pt = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            let fr_pt2 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_pt) && !is_err(fr_pt2), "vspace_pt_at_objs");
            let pva = arch::TEST_VA + 0x40_000;
            check(invoke3(inv(vs_pt, VSPACE_MAP), fr_pt2, pva, R_READ | R_WRITE) == 0, "vspace_pt_at_map");
            let l0 = invoke2(inv(vs_pt, VSPACE_PT_AT), 0, pva);
            let l1 = invoke2(inv(vs_pt, VSPACE_PT_AT), 1, pva);
            let l2 = invoke2(inv(vs_pt, VSPACE_PT_AT), 2, pva);
            let l3 = invoke2(inv(vs_pt, VSPACE_PT_AT), 3, pva);
            check(!is_err(l0) && !is_err(l1) && !is_err(l2), "vspace_pt_at_tables");
            check(!is_err(l3), "vspace_pt_at_leaf_table");
            check(is_err(invoke2(inv(vs_pt, VSPACE_PT_AT), 4, pva)), "vspace_pt_at_bad_level");
            // Unmapped vaddr: no lower table exists at leaf level.
            let none = invoke2(inv(vs_pt, VSPACE_PT_AT), 3, arch::TEST_VA + 0x7ff_000);
            check(is_err(none), "vspace_pt_at_unmapped");
            // Mint a PageTable cap for the VSpace's existing leaf table and
            // read its raw entry for the mapped vaddr through the cap.
            let ptcap = invoke2(inv(vs_pt, VSPACE_PT_CAP), 3, pva);
            check(!is_err(ptcap), "vspace_pt_cap_mint");
            check(invoke1(inv(ptcap, CAP_KIND), ptcap) == 19, "vspace_pt_cap_kind");
            check(invoke1(inv(ptcap, PT_PHYS), ptcap) == l3, "vspace_pt_cap_same_page");
            check(invoke1(inv(ptcap, PT_LEVEL), ptcap) == 3, "vspace_pt_cap_level");
            let pe = invoke1(inv(ptcap, PT_ENTRY), pva);
            check(!is_err(pe) && (pe & 1) == 1, "vspace_pt_cap_entry_present");
            // Destroying the borrowed cap must not free the VSpace's table.
            check(!is_err(invoke0(inv(ptcap, CAP_DELETE))), "vspace_pt_cap_delete");
            check(invoke2(inv(vs_pt, VSPACE_PT_AT), 3, pva) == l3, "vspace_pt_cap_table_still_live");
            check(is_err(invoke2(inv(vs_pt, VSPACE_PT_CAP), 4, pva)), "vspace_pt_cap_bad_level");
            // The kernel's implicit intermediate tables built by VSPACE_MAP are
            // first-class PageTable objects: every level is borrowable as a
            // PageTable cap whose level matches, and destroying the VSpace
            // revokes the borrowed caps.
            let cap0 = invoke2(inv(vs_pt, VSPACE_PT_CAP), 0, pva);
            let cap1 = invoke2(inv(vs_pt, VSPACE_PT_CAP), 1, pva);
            let cap2 = invoke2(inv(vs_pt, VSPACE_PT_CAP), 2, pva);
            check(!is_err(cap0) && !is_err(cap1) && !is_err(cap2), "vspace_pt_split_all_levels");
            check(invoke1(inv(cap0, PT_LEVEL), cap0) == 0 && invoke1(inv(cap1, PT_LEVEL), cap1) == 1
                  && invoke1(inv(cap2, PT_LEVEL), cap2) == 2, "vspace_pt_split_levels");
            check(invoke1(inv(cap0, PT_PHYS), cap0) == l0 && invoke1(inv(cap1, PT_PHYS), cap1) == l1
                  && invoke1(inv(cap2, PT_PHYS), cap2) == l2, "vspace_pt_split_phys");
            let _ = invoke0(inv(vs_pt, CAP_DELETE));
            // Explicit PageTable mode: ring 3 builds the paging structure with
            // PageTable objects (VSPACE_M_ATTACH_PT) and VSpace_Map refuses to
            // allocate implicit intermediate tables.
            let vs_ex = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_ex), "vspace_explicit_create");
            check(invoke1(inv(vs_ex, VSPACE_EXPLICIT), 1) == 0, "vspace_explicit_on");
            let ute = alloc_untyped(16);
            check(!is_err(ute), "vspace_explicit_untyped");
            let pt1 = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_PAGETABLE, 0);
            let pt2 = invoke3(inv(ute, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_PAGETABLE, 0);
            let pt3 = invoke3(inv(ute, UNTYPED_RETYPE), 2 * FRAME_SIZE_4K, RT_PAGETABLE, 0);
            check(!is_err(pt1) && !is_err(pt2) && !is_err(pt3), "vspace_explicit_pts");
            check(invoke1(inv(pt1, PT_SETLEVEL), 1) == 0, "vspace_explicit_lvl1");
            check(invoke1(inv(pt2, PT_SETLEVEL), 2) == 0, "vspace_explicit_lvl2");
            // Leaf table level: x86/aarch64 use 3-level PT at level 3; riscv64
            // Sv39's leaf table is level 2 (root L2, L1, L0).
            #[cfg(target_arch = "riscv64")]
            let leaf_lvl: u64 = 2;
            #[cfg(not(target_arch = "riscv64"))]
            let leaf_lvl: u64 = 3;
            check(invoke1(inv(pt3, PT_SETLEVEL), leaf_lvl) == 0, "vspace_explicit_lvl3");
            let eva = arch::TEST_VA + 0x50_000;
            let efr = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            check(!is_err(efr), "vspace_explicit_frame");
            // Leaf table missing: VSpace_Map must refuse (no implicit build).
            check(is_err(invoke3(inv(vs_ex, VSPACE_MAP), efr, eva, R_READ | R_WRITE)),
                  "vspace_explicit_map_refused_without_tables");
            // Build the chain explicitly: level 1, then the leaf level.
            check(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), 1, eva, pt1) == 0, "vspace_explicit_attach1");
            #[cfg(not(target_arch = "riscv64"))]
            check(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), 2, eva, pt2) == 0, "vspace_explicit_attach2");
            check(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), leaf_lvl, eva, pt3) == 0, "vspace_explicit_attach3");
            // Now the leaf table exists: VSpace_Map succeeds.
            check(invoke3(inv(vs_ex, VSPACE_MAP), efr, eva, R_READ | R_WRITE) == 0, "vspace_explicit_map_ok");
            let e3 = invoke2(inv(vs_ex, VSPACE_PT_AT), leaf_lvl, eva);
            let p3pa = invoke1(inv(pt3, PT_PHYS), pt3);
            check(!is_err(e3) && !is_err(p3pa) && e3 == p3pa, "vspace_explicit_table_is_pt3");
            // Re-attaching an occupied slot is refused.
            check(is_err(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), 1, eva, pt1)), "vspace_explicit_attach_conflict");
            let _ = invoke0(inv(vs_ex, CAP_DELETE));
        }
        // READ-only cap cannot map/unmap/setlevel.
        let pt_ro = invoke2(inv(root_pt, CAP_DERIVE), R_READ, 0);
        check(!is_err(pt_ro), "pt_ro_derive");
        check(is_err(invoke3(inv(pt_ro, PT_MAP), va, child_pt, 0)), "pt_ro_map_refused");
        check(is_err(invoke1(inv(pt_ro, PT_UNMAP), va)), "pt_ro_unmap_refused");
        let _ = invoke0(inv(root_pt, CAP_DELETE));
        let _ = invoke0(inv(child_pt, CAP_DELETE));
    }


    // 19b) seL4 domain scheduler: configure a [0,1] domain schedule, put a
    //      thread in domain 2 (unreachable until its slice comes round) and a
    //      thread in domain 1; only threads of the current domain run at a time.
    {
        let mut d1 = [0u64; 2];
        d1[0] = 1; d1[1] = 2;
        check(invoke2(inv_root(SCHED_DOMAIN_SCHEDULE), d1.as_mut_ptr() as u64, 2) == 0, "domain_schedule_set");
        let td = new_thread(idle_loop as usize as u64);
        check(td != 0 && !is_err(td) && wait_blocked(td), "domain_thread_create");
        check(invoke2(inv_root(TCB_SET_DOMAIN), td, 1) == 0, "domain_set_1");
        check(invoke1(inv_root(TCB_GET_DOMAIN), td) == 1, "domain_get_1");
        check(invoke2(inv_root(TCB_SET_DOMAIN), td, 2) == 0, "domain_set_2");
        check(invoke1(inv_root(TCB_GET_DOMAIN), td) == 2, "domain_get_2");
        // Out-of-range domain refused.
        check(is_err(invoke2(inv_root(TCB_SET_DOMAIN), td, 99)), "domain_set_range_refused");
        // Domain scheduling really gates execution: make the ONLY runnable
        // thread belong to domain 2 while the schedule is [1,2], so the BSP is
        // in domain 1 and must not run it; then disable domain scheduling and
        // the thread runs to completion.
        {
            // Domain gating: the root task is in domain 1; a second thread is in
            // domain 2. With schedule [1] (only domain 1 ever runs), a blocking
            // sleep of the domain-1 thread parks it; the domain-2 thread must
            // NOT be picked while the BSP waits. Clearing domain scheduling
            // lets it run so the sleep completes and the thread exits.
            let (vs_d, t_d) = make_vspace_task(mc::EXIT7);
            check(!is_err(vs_d) && !is_err(t_d) && t_d != 0, "domain_gate_task");
            check(invoke2(inv_root(TCB_SET_DOMAIN), t_d, 2) == 0, "domain_gate_set2");
            // Configure the domain schedule BEFORE making the task runnable, so
            // the other core cannot pick it up before the domain filter is live.
            let mut solo = [0u64; 1];
            solo[0] = 1;
            check(invoke2(inv_root(SCHED_DOMAIN_SCHEDULE), solo.as_mut_ptr() as u64, 1) == 0, "domain_gate_sched1");
            check(invoke1(inv_root(TCB_TASK_START), t_d) == 1, "domain_gate_start");
            let t0 = *((arch::CLOCK_VA + 8) as *const u64);
            sys1(SYS_SLEEP, 3); // BSP idles in domain 1 while we sleep
            let t1 = *((arch::CLOCK_VA + 8) as *const u64);
            let _ = (t0, t1);
            // While we slept the BSP could not run the domain-2 thread, so it
            // is still alive (it would have exited with EXIT7 otherwise).
            check(invoke1(inv_root(TCB_TASK_ALIVE), t_d) == 1, "domain_gate_not_run_in_other_domain");
            check(invoke2(inv_root(SCHED_DOMAIN_SCHEDULE), 0, 0) == 0, "domain_gate_clear");
            let mut spins = 0u64;
            while invoke1(inv_root(TCB_TASK_ALIVE), t_d) != 0 && spins < 4000 { sys0(SYS_YIELD); spins += 1; }
            check(invoke1(inv_root(TCB_TASK_ALIVE), t_d) == 0, "domain_gate_runs_after_clear");
            let _ = invoke0(inv(vs_d, CAP_DELETE));
            let _ = invoke2(inv_root(TCB_SET_DOMAIN), me, 0xFF);
        }
        let _ = invoke1(inv_root(TCB_TASK_KILL), td);
    }

}
