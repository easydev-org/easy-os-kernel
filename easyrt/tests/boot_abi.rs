//! boot_abi — BootInfo layout, initial CSpace slots, Untyped_Retype, CNode ops.
#![no_std]
#![no_main]
use easyrt as e;
const PASS: u64 = 0xA0_000A;
const FAIL: u64 = 0xA0_00FF;
fn fail(b: u64) -> ! { e::log(FAIL | (b << 16)); e::exit(1) }
fn main() -> ! {
    unsafe {
        if e::bootinfo_num_nodes() < 1 { fail(1) }
        if e::bootinfo_ipc_buffer() == 0 { fail(2) }
        let (us, ue) = e::bootinfo_region(e::BI_UNTYPED);
        if ue <= us || us < e::NUM_INITIAL_CAPS as u64 { fail(3) }
        let (sc, se) = e::bootinfo_region(e::BI_SCHEDCONTROL);
        if se <= sc { fail(4) }
        // Initial slot cap identify (seL4 cap types from the kernel).
        if e::debug_cap_identify(e::CAP_INIT_THREAD_TCB as u64) != 12 { fail(5) }
        if e::debug_cap_identify(e::CAP_INIT_THREAD_CNODE as u64) != 10 { fail(6) }
        if e::debug_cap_identify(e::CAP_INIT_THREAD_VSPACE as u64) != 9 { fail(7) }
        if e::debug_cap_identify(e::CAP_IRQ_CONTROL as u64) != 14 { fail(8) }
        if e::debug_cap_identify(e::CAP_NULL as u64) != 0 { fail(9) }
        // Untyped_Retype: endpoint + notification + TCB + Frame into fresh slots.
        let ut = us;
        if e::untyped_retype(ut, e::OT_ENDPOINT, 4, e::SELF_CNODE, 0, 0, 100, 1).is_err() { fail(10) }
        if e::debug_cap_identify(100) != 4 { fail(11) }
        if e::untyped_retype(ut, e::OT_NOTIFICATION, 6, e::SELF_CNODE, 0, 0, 101, 1).is_err() { fail(12) }
        if e::debug_cap_identify(101) != 6 { fail(13) }
        if e::untyped_retype(ut, e::OT_TCB, 0, e::SELF_CNODE, 0, 0, 102, 1).is_err() { fail(14) }
        if e::debug_cap_identify(102) != 12 { fail(15) }
        // CNode_Mint a badged copy then delete it.
        if e::cnode_mint(103, 64, e::SELF_CNODE, 100, 64, e::CAP_SEND | e::CAP_GRANT, 0xBEEF, e::SELF_CNODE).is_err() { fail(16) }
        if e::cnode_delete(103, 64).is_err() { fail(17) }
        // Invoking an empty slot returns InvalidCapability through the reply label.
        match e::invoke(0x3ff, e::INV_TCBREADREGISTERS, &[0, 1], &[]) {
            Err(e::Error::InvalidCapability) => {}
            _ => fail(18),
        }
        // Untyped_Retype range errors.
        match e::untyped_retype(ut, e::OT_ENDPOINT, 4, e::SELF_CNODE, 0, 0, 5000, 1) {
            Err(e::Error::RangeError) => {}
            _ => fail(19),
        }
        match e::untyped_retype(ut, 12345, 4, e::SELF_CNODE, 0, 0, 104, 1) {
            Err(e::Error::InvalidArgument) => {}
            _ => fail(20),
        }
        // Truncated message.
        match e::invoke(ut, e::INV_UNTYPEDRETYPE, &[e::OT_ENDPOINT], &[e::SELF_CNODE]) {
            Err(e::Error::TruncatedMessage) => {}
            _ => fail(21),
        }
        // DeleteFirst: occupied destination.
        match e::untyped_retype(ut, e::OT_ENDPOINT, 4, e::SELF_CNODE, 0, 0, 100, 1) {
            Err(e::Error::DeleteFirst) => {}
            _ => fail(22),
        }
        // TCB suspend/resume + set/get TLS on a retyped TCB.
        if e::tcb_suspend(102).is_err() { fail(23) }
        if e::tcb_resume(102).is_err() { fail(24) }
        if e::tcb_set_tls_base(102, 0x1234).is_err() { fail(25) }
        if e::tcb_set_priority(102, e::SELF_TCB, 100).is_err() { fail(26) }
        // Illegal operation label.
        match e::invoke(102, 999, &[], &[]) {
            Err(e::Error::IllegalOperation) => {}
            _ => fail(27),
        }
    }
    e::log(PASS);
    e::exit(0);
}
e::easy_entry!(main);
