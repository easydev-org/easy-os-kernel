//! ktest: minimal VMX guest run (x86_64, QEMU -cpu host,+vmx).
//!
//! Proves the full seL4 VCPU path on easyos: EPT PML4 + guest pages (code at
//! GPA 0 plus a 4-level guest page-table hierarchy), TCB_SetEPTRoot,
//! VCPU_SetTCB, VMCS guest state (64-bit long mode, flat segments), then
//! SYS_VM_ENTER enters the guest and returns the CPUID VM-exit (reason 10)
//! in MR3; re-entering at RIP 2 (the guest's `hlt`) returns the HLT VM-exit
//! (reason 12). This is the kernel mechanism an easyos VMM drives.
//!
//! seL4 vmenter ABI: MR0 = guest RIP, MR1 = primary processor controls,
//! MR2 = VM-entry interruption info. The kernel writes MR1 to
//! VMCS_CTL_PRIMARY on every entry (`vcpu_update_state_sysvmenter`), so the
//! caller must pass the HLT-exiting control bit each time (passing 0 clears
//! it and a guest `hlt` then spins forever instead of exiting).

use crate::*;

#[cfg(target_arch = "x86_64")]
use crate::harness::al::*;

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn run() {
    let ut = boot_untyped();
    let ept = retype(ut, OT_X86_EPT_PML4, 12, 1);
    check(!is_err(ept), "vmxguest_ept_pml4");
    if is_err(ept) { return; }
    // 5 guest pages: code, PML4, PDPT, PD, PT.
    let mut pages = [0u64; 5];
    for i in 0..5 {
        let f = retype(ut, OT_PAGE, 12, 1);
        if is_err(f) { check(false, "vmxguest_guest_page"); return; }
        pages[i] = f;
    }
    let mut pa = [0u64; 5];
    for i in 0..5 {
        let r = invoke0(pages[i], X86_PAGE_GET_ADDRESS);
        pa[i] = cur_mr(0);
        if r != 0 || pa[i] == 0 { check(false, "vmxguest_guest_pa"); return; }
    }
    check(true, "vmxguest_guest_pages");
    // Write guest contents via a temporary VSpace mapping, then unmap so each
    // Frame cap can be mapped into the EPT (seL4: one mapping per Frame cap).
    let gva = arch::DATA_VA + 0x2000;
    let w64 = |va: u64, off: u64, v: u64| core::ptr::write_volatile((va + off) as *mut u64, v);
    check(map_frame(SELF_VSPACE, pages[0], gva, R_READWRITE, 0) == 0, "vmxguest_map_code");
    // Code page: `cpuid` (0F A2) at RIP 0, `hlt` (F4) at RIP 2, rest `hlt`.
    for i in 0..4096usize { core::ptr::write_volatile((gva as *mut u8).add(i), 0xF4u8); }
    core::ptr::write_volatile((gva as *mut u8).add(0), 0x0Fu8);
    core::ptr::write_volatile((gva as *mut u8).add(1), 0xA2u8);
    // Issue #26 guest loop at offset 0x100: mov ecx,0x4000000; dec ecx; jnz -3; cpuid
    let insn: [u8; 10] = [0xB9, 0x00, 0x00, 0x00, 0x04, 0xFF, 0xC9, 0x75, 0xFC, 0x0F];
    for i in 0..10usize { core::ptr::write_volatile((gva as *mut u8).add(0x100 + i), insn[i]); }
    core::ptr::write_volatile((gva as *mut u8).add(0x10A), 0xA2);
    let _ = invoke0(pages[0], page_unmap_label());
    check(map_frame(SELF_VSPACE, pages[1], gva, R_READWRITE, 0) == 0, "vmxguest_map_pml4");
    w64(gva, 0, pa[2] | 0x3);
    let _ = invoke0(pages[1], page_unmap_label());
    check(map_frame(SELF_VSPACE, pages[2], gva, R_READWRITE, 0) == 0, "vmxguest_map_pdpt");
    w64(gva, 0, pa[3] | 0x3);
    let _ = invoke0(pages[2], page_unmap_label());
    check(map_frame(SELF_VSPACE, pages[3], gva, R_READWRITE, 0) == 0, "vmxguest_map_pd");
    w64(gva, 0, pa[4] | 0x3);
    let _ = invoke0(pages[3], page_unmap_label());
    check(map_frame(SELF_VSPACE, pages[4], gva, R_READWRITE, 0) == 0, "vmxguest_map_pt");
    // PT[0]: linear 0 -> GPA 0 (the EPT translates GPA 0 -> the code page).
    w64(gva, 0, 0x3);
    let _ = invoke0(pages[4], page_unmap_label());
    // EPT: code page at GPA 0 (guest RIP 0), page tables identity at their PAs.
    // seL4: the EPT PML4 must be ASID-assigned before mapping frames into it.
    let r = invoke_caps(ASID_POOL_SLOT, ASID_POOL_ASSIGN, &[], &[ept]);
    check(r == 0, "vmxguest_asid_assign");
    if invoke_caps(pages[0], X86_PAGE_MAP_EPT, &[0, R_READWRITE | 4, 0], &[ept]) != 0 {
        check(false, "vmxguest_ept_map"); return;
    }
    for i in 1..5 {
        if invoke_caps(pages[i], X86_PAGE_MAP_EPT, &[pa[i], R_READWRITE | 4, 0], &[ept]) != 0 {
            check(false, "vmxguest_ept_map"); return;
        }
    }
    check(true, "vmxguest_ept_map");

    // TCB_SetEPTRoot on the TCB that runs the guest.
    let r = invoke_caps(SELF_TCB, X86_TCB_SET_EPT_ROOT, &[], &[ept]);
    check(r == 0, "vmxguest_tcb_set_ept_root");

    let vcpu = retype(ut, OT_X86_VCPU, 12, 1);
    check(!is_err(vcpu), "vmxguest_vcpu");
    if is_err(vcpu) { return; }
    let r = invoke_caps(vcpu, X86_VCPU_SET_TCB, &[], &[SELF_TCB]);
    check(r == 0, "vmxguest_vcpu_set_tcb");
    let w = |field: u32, val: u64| invoke_caps(vcpu, X86_VCPU_WRITE_VMCS, &[field as u64, val], &[]);
    // 64-bit long mode flat segments: CS L=1 (0xA09B), data/SS (0xC093).
    check(w(0x0802, 0x8) == 0, "vmxguest_cs_sel");
    for f in [0x0800u32, 0x0804, 0x0806, 0x0808, 0x080a] { let _ = w(f, 0x10); }
    for f in [0x4800u32, 0x4802, 0x4804, 0x4806, 0x4808, 0x480a] { let _ = w(f, 0xFFFF_FFFF); }
    check(w(0x4816, 0xA09B) == 0, "vmxguest_cs_ar");
    for f in [0x4814u32, 0x4818, 0x481a, 0x481c, 0x481e] { let _ = w(f, 0xC093); }
    let _ = w(0x4820, 0x0001_0002);                      // LDTR unusable
    let _ = w(0x080e, 0x18); let _ = w(0x480e, 0x67); let _ = w(0x4822, 0x8B); // TR busy TSS
    let _ = w(0x2800, 0xFFFF_FFFF_FFFF_FFFF);            // link pointer = none
    let _ = w(0x4810, 0xFFFF); let _ = w(0x6816, 0);     // GDTR
    let _ = w(0x4812, 0xFFFF); let _ = w(0x6818, 0);     // IDTR
    let _ = w(0x2802, 0); let _ = w(0x6822, 0);          // DEBUGCTL / pending debug
    let _ = w(0x681a, 0x400);                            // DR7
    let _ = w(0x4826, 0);                                // activity state
    let _ = w(0x4824, 0);                                // interruptibility
    let _ = w(0x4828, 0);                                // SMBASE
    let _ = w(0x482a, 0); let _ = w(0x6824, 0); let _ = w(0x6826, 0); // SYSENTER
    // 64-bit guest: CR0 = PG|PE|ET|NE, CR4 = PAE, EFER = LME|LMA, CR3 = PML4.
    check(w(0x6800, 0x8000_0031) == 0, "vmxguest_cr0");
    check(w(0x6804, 0x20) == 0, "vmxguest_cr4");
    let _ = w(0x2806, (1 << 8) | (1 << 10));
    let _ = w(0x6802, pa[1]);
    let _ = w(0x6820, 0x2);
    let _ = w(0x681c, 0);
    let _ = w(0x681e, 0);
    let _ = w(0x2804, 0x0007_0406_0007_0406);            // IA32_PAT
    // Controls: PIN 0; PRIMARY HLT-exit (bit 7) + activate secondary (bit 31);
    // SECONDARY EPT (bit 1); EXIT 0; ENTRY IA-32e mode (bit 9).
    let _ = w(0x4000, 0);
    let _ = w(0x4002, (1 << 7) | (1 << 31));
    let _ = w(0x401e, (1 << 1));
    let _ = w(0x400c, 0);
    let _ = w(0x4012, 1 << 9);
    let _ = w(0x4004, 0);
    let r = invoke_caps(vcpu, X86_VCPU_READ_VMCS, &[0x4012], &[]);
    let entry_eff = if r == 0 { cur_mr(0) } else { 0 };
    check(r == 0 && entry_eff & (1 << 9) != 0, "vmxguest_entry_ia32e");

    // seL4 vmenter ABI: MR0 = guest RIP, MR1 = primary controls (the kernel
    // writes MR1 to VMCS_CTL_PRIMARY on every entry), MR2 = int info.
    let ppc = (1u64 << 7) | (1u64 << 31);
    // Entry 1: RIP 0 -> `cpuid` -> VM-exit reason 10.
    for i in 0..25 { *((ipc_buf() as *mut u64).add(IPC_W_MSG + i)) = 0; }
    let o = syscall_raw(-32, 0, mi_new(0, 0, 0, 3), [0, ppc, 0, 0], 0, 0);
    note_out(o);
    check(mi_label(o.info) == 1, "vmxguest_vmenter_result_fault");
    check(cur_mr(0) == 0, "vmxguest_mr0_rip0");
    let reason = cur_mr(3);
    check(reason == 10, "vmxguest_exit_cpuid");

    // Entry 2: re-enter at RIP 2 -> `hlt` -> VM-exit reason 12.
    for i in 0..25 { *((ipc_buf() as *mut u64).add(IPC_W_MSG + i)) = 0; }
    let o2 = syscall_raw(-32, 0, mi_new(0, 0, 0, 3), [2, ppc, 0, 0], 0, 0);
    note_out(o2);
    check(mi_label(o2.info) == 1, "vmxguest_vmenter2_result_fault");
    check(cur_mr(0) == 2, "vmxguest_mr0_rip2");
    let reason2 = cur_mr(3);
    check(reason2 == 12, "vmxguest_exit_hlt");
    if reason2 != 12 {
        let r = invoke_caps(vcpu, X86_VCPU_READ_VMCS, &[0x4400], &[]);
        put_str("DBG vmxguest instr_err="); put_hex(if r == 0 { cur_mr(0) } else { 0xdead });
        put_str(" reason="); put_hex(reason2);
        put_str(" qual="); put_hex(cur_mr(4));
        put_str(" rip="); put_hex(cur_mr(0));
        put_str("\n");
    }
    let _ = invoke_caps(vcpu, X86_VCPU_SET_TCB, &[], &[SELF_TCB]);

    // Issue #26 (seL4 handleVmexit EXTERNAL_INTERRUPT): a host interrupt
    // arriving while the guest runs must be handled by the kernel (then the
    // guest re-entered), not surfaced to the ring-3 VMM as exit reason 1.
    // The guest code page already has at offset 0x100:
    //   mov ecx, 0x4000000   ; ~67M iterations (~30 ms on KVM)
    // loop: dec ecx; jnz loop
    //   cpuid                -> exit reason 10
    // Entry at RIP 0x100 (linear 0x100 -> PT[0] -> GPA 0x100 -> code page).
    for i in 0..25 { *((ipc_buf() as *mut u64).add(IPC_W_MSG + i)) = 0; }
    let o3 = syscall_raw(-32, 0, mi_new(0, 0, 0, 3), [0x100, ppc, 0, 0], 0, 0);
    note_out(o3);
    check(mi_label(o3.info) == 1, "vmxguest_irq_vmenter_result");
    let reason3 = cur_mr(3);
    check(reason3 == 10, "vmxguest_irq_exit_cpuid");
    if reason3 != 10 {
        put_str("DBG vmxguest_irq reason="); put_hex(reason3);
        put_str(" rip="); put_hex(cur_mr(0));
        put_str("\n");
    }
}

/// Non-x86: VT-x is x86_64-only, so there is no VMX guest test to run.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) unsafe fn run() {}
