//! arch_wrappers — seL4 invocation wrappers for TCB_CopyRegisters,
//! CNode_CancelBadgedSends, ASIDControl_MakePool, Domain/SchedContext,
//! x86 IOPort/IOPageTable, PageTable Map/Unmap and EPT/VCPU (issue #27
//! easyrt follow-up) over the base-linux ABI mock.
#![no_std]
#![no_main]
use easyrt as e;

const PASS: u64 = 0xA0_000C;
const FAIL: u64 = 0xA0_00FF;
fn fail(b: u64) -> ! { e::log(FAIL | (b << 16)); e::exit(1) }

fn main() -> ! {
    unsafe {
        let ut = e::bi(e::BI_UNTYPED);
        // Slots 100.. are free in the base-linux root CNode.
        // Child untyped + TCB/SC/EPT/VCPU/IOPT/PageTable objects.
        if e::untyped_retype(ut, e::OT_UNTYPED, 12, e::SELF_CNODE, 0, 0, 100, 1).is_err() { fail(1) }
        if e::debug_cap_identify(100) != 2 { fail(2) }
        for (slot, ty, bits) in [
            (101u64, e::OT_TCB, 0u64),
            (102u64, e::OT_TCB, 0u64),
            (103u64, e::OT_SCHED_CONTEXT, 7u64),
        ] {
            if e::untyped_retype(ut, ty, bits, e::SELF_CNODE, 0, 0, slot, 1).is_err() { fail(3) }
        }
        // Domain schedule ops.
        if e::domain_set_set(0, 101).is_err() { fail(4) }
        if e::domain_schedule_configure(0, 0, 1000).is_err() { fail(5) }
        if e::domain_schedule_set_start(0).is_err() { fail(6) }
        // SchedContext bind/unbind/unbind-object/yield-to.
        if e::sched_context_bind(103, 101).is_err() { fail(7) }
        if e::sched_context_yield_to(103).is_err() { fail(8) }
        if e::sched_context_unbind_object(103, 101).is_err() { fail(9) }
        if e::sched_context_unbind(103).is_err() { fail(10) }
        // ASIDControl_MakePool into slot 104.
        if e::asid_control_make_pool(100, e::SELF_CNODE, 104, 64).is_err() { fail(11) }
        if e::debug_cap_identify(104) != 13 { fail(12) }
        // CNode_CancelBadgedSends on an Endpoint cap (slot 105); the null slot
        // 0 is rejected.
        if e::untyped_retype(ut, e::OT_ENDPOINT, 4, e::SELF_CNODE, 0, 0, 105, 1).is_err() { fail(13) }
        if e::cnode_cancel_badged_sends(e::SELF_CNODE, 105, 64).is_err() { fail(13) }
        match e::cnode_cancel_badged_sends(e::SELF_CNODE, 0, 64) {
            Err(e::Error::IllegalOperation) => {}
            _ => fail(13),
        }
        // TCB_CopyRegisters: write regs into source 101, copy integer+frame
        // into 102, read them back.
        if e::tcb_write_registers(101, false, 4, &[0x11, 0x22, 0x33, 0x44]).is_err() { fail(14) }
        if e::tcb_copy_registers(102, 101, false, false, true, true, 0).is_err() { fail(15) }
        let r = match e::tcb_read_registers(102, false, 4) {
            Ok(r) => r, Err(_) => fail(16),
        };
        if r[0] != 0x11 || r[1] != 0x22 || r[2] != 0x33 || r[3] != 0x44 { fail(17) }

        // PageTable objects + Map/Unmap wrappers.
        #[cfg(target_arch = "x86_64")]
        {
            for (slot, ty) in [
                (110u64, e::OT_X86_PDPT),
                (111u64, e::OT_X86_PAGE_DIRECTORY),
                (112u64, e::OT_X86_PAGE_TABLE),
            ] {
                if e::untyped_retype(ut, ty, 12, e::SELF_CNODE, 0, 0, slot, 1).is_err() { fail(20) }
                if e::debug_cap_identify(slot) != 3 { fail(21) }
            }
            if e::pdpt_map(110, e::SELF_VSPACE, 0x4000_0000_0000, 0).is_err() { fail(22) }
            if e::pdpt_unmap(110).is_err() { fail(23) }
            if e::page_directory_map(111, e::SELF_VSPACE, 0x4000_0000_0000, 0).is_err() { fail(24) }
            if e::page_directory_unmap(111).is_err() { fail(25) }
            if e::page_table_map(112, e::SELF_VSPACE, 0x4000_0000_0000, 0).is_err() { fail(26) }
            if e::page_table_unmap(112).is_err() { fail(27) }
        }
        // EPT PML4 + VCPU + I/O page table + frame (x86 only).
        #[cfg(target_arch = "x86_64")]
        {
            for (slot, ty) in [
                (120u64, e::OT_X86_EPT_PML4),
                (121u64, e::OT_X86_EPT_PDPT),
                (122u64, e::OT_X86_VCPU),
                (123u64, e::OT_X86_IO_PAGE_TABLE),
                (124u64, e::OT_X86_4K),
            ] {
                if e::untyped_retype(ut, ty, 12, e::SELF_CNODE, 0, 0, slot, 1).is_err() { fail(30) }
            }
            if e::debug_cap_identify(120) != 29 { fail(31) }
            if e::frame_map_ept(124, 120, 0x1000, e::CAP_READ_WRITE, 0).is_err() { fail(32) }
            if e::ept_table_map(121, 120, 1, 0x4000_0000, 0).is_err() { fail(33) }
            if e::ept_table_unmap(121, 1).is_err() { fail(34) }
            if e::tcb_set_ept_root(101, 120).is_err() { fail(35) }
            if e::vcpu_set_tcb(122, 101).is_err() { fail(36) }
            if e::vcpu_write_vmcs(122, 0x4016, 0).is_err() { fail(37) }
            if e::vcpu_read_vmcs(122, 0x4016).is_err() { fail(38) }
            if e::vcpu_write_registers(122, &[0; 15]).is_err() { fail(39) }
            if e::vcpu_write_msrs(122, 0xc000_0082, 0).is_err() { fail(40) }
            if e::vcpu_read_msr(122, 0x485).is_err() { fail(41) }
            // IOPort control issue into slot 130, then out8/in8 on port 0x80.
            if e::ioport_control_issue(0x80, 0x83, e::SELF_CNODE, 130, 64).is_err() { fail(42) }
            if e::debug_cap_identify(130) != 19 { fail(43) }
            if e::ioport_out8(130, 0x80, 0xAB).is_err() { fail(44) }
            match e::ioport_in8(130, 0x80) {
                Ok(_) => {}
                Err(_) => fail(45),
            }
            // Out-of-range port is rejected (IllegalOperation).
            if e::ioport_in8(130, 0x90).is_ok() { fail(46) }
            // I/O page table map needs an IOSpace cap (not available here):
            // the wrapper must reach the kernel and report InvalidCapability.
            match e::iopt_map(123, 0, 0x1000) {
                Err(e::Error::InvalidCapability) | Err(e::Error::TruncatedMessage) => {}
                _ => fail(47),
            }
        }
        // CNode_CancelBadgedSends on an empty slot must fail IllegalOperation.
        match e::cnode_cancel_badged_sends(e::SELF_CNODE, 999, 64) {
            Err(e::Error::IllegalOperation) => {}
            _ => fail(48),
        }
    }
    e::log(PASS);
    e::exit(0);
}
e::easy_entry!(main);
