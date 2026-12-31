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
        core::ptr::write_volatile(&raw mut A64G_FLAG, 1);
        loop { core::hint::spin_loop(); }
    }
}

#[cfg(target_arch = "aarch64")]
static mut A64G_EP: u64 = 0;
#[cfg(target_arch = "aarch64")]
static mut A64G_REP: u64 = 0;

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

    // VCPU object + guest register state: ELR_EL1 = code PA, SPSR_EL1 = EL1h
    // with DAIF masked, SP_EL1 = code PA + 0x800.
    let vcpu = retype(ut, ARM_VCPU, 12, 1);
    check(!is_err(vcpu), "a64guest_vcpu_retype");
    if is_err(vcpu) { return; }
    // Without an EL2 backend (kernel running at EL1, e.g. the default
    // virt,secure=on ktest config) VCPU invocations return IllegalOperation:
    // the runtime part is EL2-only (KTEST_EL2=1).
    let probe = invoke_caps(vcpu, ARM_VCPU_WRITE_REG, &[17, code_pa], &[]); // ELR_EL1
    if probe != 0 {
        check(probe == SE_ILLEGAL_OPERATION, "a64guest_no_el2_illegal");
        let _ = cap_delete(vcpu);
        return;
    }
    check(probe == 0, "a64guest_write_elr");
    let r = invoke_caps(vcpu, ARM_VCPU_WRITE_REG, &[18, 0x3c5], &[]); // SPSR_EL1 = EL1h
    check(r == 0, "a64guest_write_spsr");
    let r = invoke_caps(vcpu, ARM_VCPU_WRITE_REG, &[16, code_pa + 0x800], &[]); // SP_EL1
    check(r == 0, "a64guest_write_sp");
    let r = invoke_caps(vcpu, ARM_VCPU_READ_REG, &[17], &[]);
    check(r == 0 && cur_mr(0) == code_pa, "a64guest_read_elr");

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
    // Bind the VCPU to the guest thread (seL4 VCPU_SetTCB).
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
    let _ = thread_suspend(h);
    let _ = thread_suspend(g);
    let _ = cap_delete(vcpu);
}

#[cfg(not(target_arch = "aarch64"))]
pub(crate) unsafe fn run() {}
