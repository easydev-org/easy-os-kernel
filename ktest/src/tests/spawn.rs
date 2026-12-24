//! ktest: TCB creation / resume / scheduling.

use crate::*;

pub(crate) unsafe fn run() {
    // Create a TCB + SC, configure, write entry/stack, resume and verify it runs.
    let tcb = make_tcb();
    check(!is_err(tcb), "spawn_tcb_create");
    let sc = make_sched_context(7);
    check(!is_err(sc), "spawn_sc_create");
    let ipb = make_frame();
    check(!is_err(ipb), "spawn_ipb_create");
    let buf_va = IPC_BUF_VA + 9 * 0x1000;
    let _ = invoke_caps(ipb, page_map_label(), &[buf_va, R_READWRITE, 0], &[SELF_VSPACE]);
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "spawn_tcb_configure");
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[0, 100], &[SELF_TCB, sc, 0]);
    check(r == 0, "spawn_tcb_sched");
    write_thread_entry(tcb, idle_loop as usize as u64, 0x80_0020_0000);
    let r = thread_resume(tcb);
    check(r == 0, "spawn_resume");
    let r = thread_suspend(tcb);
    check(r == 0, "spawn_suspend");
}

#[no_mangle]
pub extern "C" fn idle_loop(_arg: u64) -> ! {
    unsafe { loop { sys_yield(); } }
}
