//! ktest: task-table scaling stress (P8.34, >64 TCBs).
//!
//! seL4 has no global task table: TCBs come from untyped retype and the
//! kernel's per-task metadata must scale with the number of live TCBs
//! (issue #28 removed the MAX_TASKS=64 transplant limit). Create 96 TCB +
//! SchedContext pairs, configure each, resume/suspend each, then verify all
//! of them and delete them again (no task-slot leak).

use crate::*;

pub(crate) unsafe fn run() {
    const N: usize = 96;
    let mut tcbs = [0u64; N];
    let mut scs = [0u64; N];
    let mut ok = true;
    for i in 0..N {
        let tcb = make_tcb();
        if is_err(tcb) { ok = false; break; }
        tcbs[i] = tcb;
        let sc = make_sched_context(7);
        if is_err(sc) { ok = false; break; }
        scs[i] = sc;
    }
    check(ok, "stress_96_tcb_create");
    // Configure + schedule each pair.
    let mut cfg_ok = true;
    for i in 0..N {
        let r = invoke_caps(tcbs[i], INV_TCBCONFIGURE, &[0, 0, 0], &[SELF_CNODE, SELF_VSPACE, 0]);
        if r != 0 { cfg_ok = false; break; }
        let r = invoke_caps(tcbs[i], INV_TCBSETSCHEDPARAMS, &[0, 100], &[SELF_TCB, scs[i], 0]);
        if r != 0 { cfg_ok = false; break; }
    }
    check(cfg_ok, "stress_96_tcb_configure");
    // Resume + suspend one by one (they idle-loop, so suspend immediately
    // after resume is safe on a cooperative single-core test).
    let mut run_ok = true;
    for i in 0..N {
        let r = thread_resume(tcbs[i]);
        if r != 0 { run_ok = false; break; }
        let r = thread_suspend(tcbs[i]);
        if r != 0 { run_ok = false; break; }
    }
    check(run_ok, "stress_96_tcb_resume_suspend");
    // Delete every TCB and SC again (the task table slots must be reusable).
    let mut del_ok = true;
    for i in 0..N {
        if is_err(cap_delete(tcbs[i])) { del_ok = false; }
        if is_err(cap_delete(scs[i])) { del_ok = false; }
    }
    check(del_ok, "stress_96_tcb_delete");
    // After deleting all 96, a fresh pair still works (no leak).
    let tcb = make_tcb();
    check(!is_err(tcb), "stress_after_delete_tcb");
    let r = thread_resume(tcb);
    check(r == 0, "stress_after_delete_resume");
    let r = thread_suspend(tcb);
    check(r == 0, "stress_after_delete_suspend");
}

#[no_mangle]
pub extern "C" fn stress_idle_loop(_arg: u64) -> ! {
    unsafe { loop { sys_yield(); } }
}
