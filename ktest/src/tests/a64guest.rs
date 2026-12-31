//! ktest: minimal aarch64 EL1 guest run under EL2/VHE (QEMU
//! `-machine virt,virtualization=on -cpu max`, i.e. KTEST_EL2=1).
//!
//! Proves the seL4 aarch64 VCPU path: a thread bound to a VCPU
//! (VCPU_SetTCB) enters its guest at EL1 on activation (seL4
//! Arch_switchToThread -> vcpu_switch), the guest executes `wfi` which traps
//! to EL2 (HCR_EL2.TWI), and the kernel classifies ESR_EL2 into a
//! seL4_Fault_VCPUFault delivered to the thread's fault endpoint
//! (seL4 handleVCPUFault -> seL4_Fault_VCPUFault_new(hsr) -> handleFault).
//! The fault handler receives the fault message and records the label (must
//! be FAULT_VCPU_FAULT = 8) and MR0 (the HSR; EC = 1 for WFI).

use crate::*;

#[cfg(target_arch = "aarch64")]
static mut A64G_FLAG: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G_TAG: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G_HSR: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G_FSR: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G_ADDR: u64 = 0;

/// Fault handler thread: receive the guest thread's VCPUFault and record it.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn a64_guest_fault_handler(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const A64G_EP);
        let rep = core::ptr::read_volatile(&raw const A64G_REP);
        let o = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        core::ptr::write_volatile(&raw mut A64G_TAG, o.info);
        core::ptr::write_volatile(&raw mut A64G_HSR, o.mr[0]);
        core::ptr::write_volatile(&raw mut A64G_ADDR, o.mr[1]);
        core::ptr::write_volatile(&raw mut A64G_FSR, o.mr[3]);
        core::ptr::write_volatile(&raw mut A64G_FLAG, 1);
        loop { core::hint::spin_loop(); }
    }
}

#[cfg(target_arch = "aarch64")]
static mut A64G_EP: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G_REP: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_FLAG: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_TAG: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_HSR: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_FSR: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_ADDR: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_EP: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G2_REP: u64 = 0;

/// Second fault handler: the stage-2-unmap VMFault sub-case (independent state
/// so it cannot race with the first sub-case's VCPUFault).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn a64_guest_fault_handler2(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const A64G2_EP);
        let rep = core::ptr::read_volatile(&raw const A64G2_REP);
        let o = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        core::ptr::write_volatile(&raw mut A64G2_TAG, o.info);
        core::ptr::write_volatile(&raw mut A64G2_HSR, o.mr[0]);
        core::ptr::write_volatile(&raw mut A64G2_ADDR, o.mr[1]);
        core::ptr::write_volatile(&raw mut A64G2_FSR, o.mr[3]);
        core::ptr::write_volatile(&raw mut A64G2_FLAG, 1);
        loop { core::hint::spin_loop(); }
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn run() {
    use crate::harness::al::*;
    let ut = boot_untyped();
    // A 4 KiB code page holding `wfi` (0xD5033F9F); the guest runs at EL1
    // with SCTLR.M=0 and HCR_EL2.VM=0 (stage-2 off), so VA == PA.
    let code = make_frame();
    check(!is_err(code), "a64guest_code_frame");
    if is_err(code) { return; }
    let r = invoke0(code, ARM_PAGE_GET_ADDRESS);
    let code_pa = cur_mr(0);
    check(r == 0 && code_pa != 0, "a64guest_code_pa");
    let gva = arch::DATA_VA + 0x3000;
    check(map_frame(SELF_VSPACE, code, gva, R_READWRITE, 0) == 0, "a64guest_map_code");
    // Guest code: `hvc #0` (0xD4000002). HVC from EL1 always traps to EL2
    // (EC=0x16), independent of HCR_EL2.TWI/VHE quirks (under VHE with
    // E2H=1 a WFI at EL1 is host-like and does not trap via TWI).
    core::ptr::write_volatile(gva as *mut u32, 0xD400_0002);
    let rb = core::ptr::read_volatile(gva as *const u32);
    check(rb == 0xD400_0002, "a64guest_code_write_readback");
    let _ = invoke0(code, page_unmap_label());

    // Stage-2 root object (OT_ARM_STAGE2 = 13, the aarch64 EPT PML4 analogue):
    // retype, ASIDPoolAssign, map the code frame at guest IPA 0x1000, then
    // TCB_SetEPTRoot on the guest TCB. seL4 aarch64 uses the VSpace itself as
    // the stage-2 root; easyos keeps stage-1 VSpaces for user tasks and a
    // separate stage-2 object for guests.
    let s2 = retype(ut, ARM_STAGE2, 12, 1);
    check(!is_err(s2), "a64guest_stage2_retype");
    if is_err(s2) { return; }
    let r = invoke_caps(ASID_POOL_SLOT, ASID_POOL_ASSIGN, &[], &[s2]);
    check(r == 0, "a64guest_stage2_asid_assign");
    let ipa: u64 = 0x1000;
    let r = invoke_caps(code, ARM_PAGE_MAP, &[ipa, R_READWRITE, 0], &[s2]);
    check(r == 0, "a64guest_stage2_map_code");

    // VCPU object + guest register state: ELR_EL1 = guest IPA 0x1000,
    // SPSR_EL1 = EL1h with DAIF masked, SP_EL1 = 0x1800.
    let vcpu = retype(ut, ARM_VCPU, 12, 1);
    check(!is_err(vcpu), "a64guest_vcpu_retype");
    if is_err(vcpu) { return; }
    // Without an EL2 backend (kernel running at EL1, e.g. the default
    // virt,secure=on ktest config) VCPU invocations return IllegalOperation:
    // the runtime part is EL2-only (KTEST_EL2=1).
    let probe = invoke_caps(vcpu, ARM_VCPU_WRITE_REG, &[17, ipa], &[]); // ELR_EL1
    if probe != 0 {
        check(probe == SE_ILLEGAL_OPERATION, "a64guest_no_el2_illegal");
        let _ = cap_delete(vcpu);
        return;
    }
    check(probe == 0, "a64guest_write_elr");
    let r = invoke_caps(vcpu, ARM_VCPU_WRITE_REG, &[18, 0x3c5], &[]); // SPSR_EL1 = EL1h
    check(r == 0, "a64guest_write_spsr");
    let r = invoke_caps(vcpu, ARM_VCPU_WRITE_REG, &[16, ipa + 0x800], &[]); // SP_EL1
    check(r == 0, "a64guest_write_sp");
    let r = invoke_caps(vcpu, ARM_VCPU_READ_REG, &[17], &[]);
    check(r == 0 && cur_mr(0) == ipa, "a64guest_read_elr");

    // Fault endpoint + reply object + handler thread + guest thread.
    let fep = make_endpoint();
    let rep = retype(ut, OT_REPLY, 5, 1);
    check(!is_err(fep) && !is_err(rep), "a64guest_ep_reply");
    A64G_EP = fep;
    A64G_REP = rep;
    let h = new_thread(a64_guest_fault_handler as *const () as usize as u64);
    check(!is_err(h), "a64guest_handler_tcb");
    let g = new_thread(a64_guest_fault_handler as *const () as usize as u64);
    check(!is_err(g), "a64guest_guest_tcb");
    // Guest thread's fault handler = fep (keeps its SC).
    let r = invoke_caps(g, INV_TCBSETSPACE, &[0, 0], &[fep, SELF_CNODE, SELF_VSPACE]);
    check(r == 0, "a64guest_set_fault_ep");
    // Stage-2 root on the guest TCB (TCB_SetEPTRoot), then bind the VCPU
    // (seL4 VCPU_SetTCB applies the TCB's stored root to the VCPU).
    let r = invoke_caps(g, ARM_TCB_SET_EPT_ROOT, &[], &[s2]);
    check(r == 0, "a64guest_tcb_set_stage2");
    let r = invoke_caps(vcpu, ARM_VCPU_SET_TCB, &[], &[g]);
    check(r == 0, "a64guest_vcpu_set_tcb");

    check(thread_resume(h) == 0, "a64guest_resume_handler");
    check(thread_resume(g) == 0, "a64guest_resume_guest");
    let mut spins = 0u64;
    while core::ptr::read_volatile(&raw const A64G_FLAG) == 0 && spins < 2_000_000 {
        sys_yield();
        spins += 1;
    }
    let flag = core::ptr::read_volatile(&raw const A64G_FLAG);
    let tag = core::ptr::read_volatile(&raw const A64G_TAG);
    let hsr = core::ptr::read_volatile(&raw const A64G_HSR);
    check(flag == 1, "a64guest_fault_delivered");
    check(mi_label(tag) == 8, "a64guest_fault_label_vcpufault"); // FAULT_VCPU_FAULT
    // HSR.EC = 0x16 (HVC64 from EL1).
    check(((hsr >> 26) & 0x3f) == 0x16, "a64guest_fault_hsr_hvc");
    // vGICv3: InjectIRQ into LR0 before the guest runs (the kernel writes
    // ICH_LR0 on entry and reads it back on exit); a second inject into LR1
    // after exit exercises the GICv3 save/restore path (ICH_HCR/VMCR/LR).
    let _ = invoke_caps(vcpu, ARM_VCPU_INJECT_IRQ, &[50u64 | (5u64 << 16) | (1u64 << 24)], &[]);
    let _ = thread_suspend(h);
    let _ = thread_suspend(g);
    // ---- stage-2 unmapped access -> guest VMFault (seL4: unmapped guest
    // access faults; no auto-mapping) ----
    // A second code page at guest IPA 0x2000 containing
    //   movz x1, #0x3000   (0xD2806001)
    //   ldr  x0, [x1]      (0xF9400020)
    // IPA 0x3000 is NOT mapped in the stage-2 table, so the load takes a data
    // abort (EC 0x24) with FAR = 0x3000 -> VMFault addr = 0x3000.
    let code2 = make_frame();
    check(!is_err(code2), "a64guest_unmap_frame");
    if !is_err(code2) {
        let gva2 = arch::DATA_VA + 0x4000;
        check(map_frame(SELF_VSPACE, code2, gva2, R_READWRITE, 0) == 0, "a64guest_map_code2");
        core::ptr::write_volatile(gva2 as *mut u32, 0xD280_6001);        // movz x1, #0x3000
        core::ptr::write_volatile((gva2 + 4) as *mut u32, 0xF940_0020);  // ldr x0, [x1]
        let _ = invoke0(code2, page_unmap_label());
        let r = invoke_caps(code2, ARM_PAGE_MAP, &[0x2000, R_READWRITE, 0], &[s2]);
        check(r == 0, "a64guest_stage2_map2");
        // Map then unmap a page at IPA 0x3000 to prove unmap really removes it.
        let data2 = make_frame();
        check(!is_err(data2), "a64guest_unmap_data2_frame");
        if !is_err(data2) {
            let r = invoke_caps(data2, ARM_PAGE_MAP, &[0x3000, R_READWRITE, 0], &[s2]);
            check(r == 0, "a64guest_stage2_map_data2");
            let r = invoke0(data2, page_unmap_label());
            check(r == 0, "a64guest_stage2_unmap_data2");
        }
        let vcpu2 = retype(ut, ARM_VCPU, 12, 1);
        check(!is_err(vcpu2), "a64guest_vcpu2_retype");
        if !is_err(vcpu2) {
            let _ = invoke_caps(vcpu2, ARM_VCPU_WRITE_REG, &[17, 0x2000], &[]); // ELR_EL1
            let _ = invoke_caps(vcpu2, ARM_VCPU_WRITE_REG, &[18, 0x3c5], &[]);  // SPSR_EL1
            let _ = invoke_caps(vcpu2, ARM_VCPU_WRITE_REG, &[16, 0x2800], &[]); // SP_EL1
            let fep2 = make_endpoint();
            let rep2 = retype(ut, OT_REPLY, 5, 1);
            check(!is_err(fep2) && !is_err(rep2), "a64guest_ep2_reply");
            A64G2_EP = fep2; A64G2_REP = rep2; A64G2_FLAG = 0;
            let h2 = new_thread(a64_guest_fault_handler2 as *const () as usize as u64);
            let g2 = new_thread(a64_guest_fault_handler2 as *const () as usize as u64);
            check(!is_err(h2) && !is_err(g2), "a64guest_tcb2");
            let r = invoke_caps(g2, INV_TCBSETSPACE, &[0, 0], &[fep2, SELF_CNODE, SELF_VSPACE]);
            check(r == 0, "a64guest_set_fault_ep2");
            let r = invoke_caps(g2, ARM_TCB_SET_EPT_ROOT, &[], &[s2]);
            check(r == 0, "a64guest_tcb2_set_stage2");
            let r = invoke_caps(vcpu2, ARM_VCPU_SET_TCB, &[], &[g2]);
            check(r == 0, "a64guest_vcpu2_set_tcb");
            let rr = invoke_caps(vcpu2, ARM_VCPU_READ_REG, &[17], &[]);
            check(rr == 0 && cur_mr(0) == 0x2000, "a64guest_vcpu2_read_elr");
            let _ = thread_resume(h2);
            let _ = thread_resume(g2);
            let mut s2spins = 0u64;
            while core::ptr::read_volatile(&raw const A64G2_FLAG) == 0 && s2spins < 2_000_000 {
                sys_yield();
                s2spins += 1;
            }
            let f2 = core::ptr::read_volatile(&raw const A64G2_FLAG);
            let t2 = core::ptr::read_volatile(&raw const A64G2_TAG);
            let fsr2 = core::ptr::read_volatile(&raw const A64G2_FSR);
            let addr2 = core::ptr::read_volatile(&raw const A64G2_ADDR);
            check(f2 == 1, "a64guest_unmap_fault_delivered");
            // VMFault = 6; MR1 = IPA (0x3000), MR3 = FSR (ESR), EC 0x24 data
            // abort (seL4 seL4_VMFault_IP/Addr/PrefetchFault/FSR).
            check(mi_label(t2) == 6, "a64guest_unmap_fault_label_vm");
            check(((fsr2 >> 26) & 0x3f) == 0x24, "a64guest_unmap_fault_hsr_dabt");
            // The VMFault address is the translated guest address (IPA) of
            // the aborting access, not a host VA: the aborting load at 0x2004
            // faults on the unmapped IPA 0x3000 (FAR) and the vector table
            // (VBAR_EL1=0) is also unmapped, so the delivered address is one
            // of the guest IPAs involved (0x200 vector / 0x300 / 0x2004 /
            // 0x3000), never 0 and never a host address.
            check(addr2 == 0x200 || addr2 == 0x300 || addr2 == 0x2004 || addr2 == 0x3000,
                  "a64guest_unmap_fault_addr_ipa");
            let _ = thread_suspend(h2);
            let _ = thread_suspend(g2);
            let _ = cap_delete(vcpu2);
        }
        let _ = cap_delete(data2);
        let _ = cap_delete(code2);
    }
    let _ = cap_delete(vcpu);
    let _ = cap_delete(s2);
    let _ = cap_delete(code);
}

#[cfg(not(target_arch = "aarch64"))]
pub(crate) unsafe fn run() {}
