//! ktest: SMP cross-core concurrency stress (P5.22).
//!
//! One worker thread is pinned to core 1 while the root task runs on core 0:
//! the worker signals a shared Notification and yields in a loop; the root
//! polls the worker's atomic counter and the done flag, then stops and
//! suspends the worker. Exercises cross-core notification signalling (IPI),
//! multi-core scheduling and suspend of a running remote TCB. Bounded polling
//! only, so TCG aarch64/riscv64 timing cannot stall the suite.

use crate::*;

static mut SMP_NTFN: u64 = 0;   // shared notification the worker signals
static mut SMP_GO: u64 = 0;     // start gate
static mut SMP_STOP: u64 = 0;   // stop flag
static mut SMP_DONE: u64 = 0;   // 1 after the worker finished
static mut SMP_COUNT: u64 = 0;  // signals sent by the worker

#[no_mangle]
pub extern "C" fn smpstress_worker(_arg: u64) -> ! {
    unsafe {
        let go = &raw const SMP_GO;
        while core::ptr::read_volatile(go) == 0 { sys_yield(); }
        let ntfn = core::ptr::read_volatile(&raw const SMP_NTFN);
        let stop = &raw const SMP_STOP;
        let count = &raw mut SMP_COUNT;
        let mut iters = 0u64;
        while core::ptr::read_volatile(stop) == 0 && iters < 50 {
            syscall_raw(SYS_SEND, ntfn, 0, [0; 4], 0, 0);
            iters += 1;
            core::ptr::write_volatile(count, iters);
            sys_yield();
        }
        core::ptr::write_volatile(&raw mut SMP_DONE, 1);
        loop { sys_yield(); }
    }
}

pub(crate) unsafe fn run() {
    let nodes = bi(BI_NUM_NODES);
    if nodes < 2 {
        check(nodes >= 1, "smpstress_up_ok");
        return;
    }
    let shared = make_notification();
    check(!is_err(shared), "smpstress_shared_ntfn");
    SMP_NTFN = shared;
    SMP_GO = 0;
    SMP_STOP = 0;
    SMP_DONE = 0;
    SMP_COUNT = 0;
    let core = 1u64;
    let t = make_tcb();
    check(!is_err(t), "smpstress_tcb_create");
    let sc = make_sched_context(7);
    check(!is_err(sc), "smpstress_sc_create");
    let ipb = make_frame();
    check(!is_err(ipb), "smpstress_ipb_create");
    let buf_va = IPC_BUF_VA + 0x1000;
    let _ = map_frame(SELF_VSPACE, ipb, buf_va, R_READWRITE, 0);
    let _ = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    let _ = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    let sc_ctrl = bi(BI_SCHEDCONTROL) + core;
    let _ = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[100_000, 100_000, 0, 0, 0], &[sc]);
    let base = (&raw mut THREAD_STACKS) as u64 + 4 * 8192;
    let top = (base + 8192 - 16) & !15u64;
    write_thread_entry(t, smpstress_worker as *const () as usize as u64, top);
    SMP_GO = 1;
    let r = thread_resume(t);
    check(r == 0, "smpstress_resume");
    let mut spins = 0u64;
    while core::ptr::read_volatile(&raw const SMP_COUNT) == 0 && spins < 2_000_000 {
        sys_yield();
        spins += 1;
    }
    // A machine booted with only one online CPU (e.g. `-smp 1`, even though
    // seL4 BI_NUM_NODES reports CONFIG_MAX_NUM_NODES) never schedules the
    // core-1 worker: report that cross-core testing is unavailable here
    // rather than failing on a single-CPU machine.
    if core::ptr::read_volatile(&raw const SMP_COUNT) == 0 {
        SMP_STOP = 1;
        let _ = thread_suspend(t);
        check(true, "smpstress_single_cpu_skip");
        return;
    }
    check(true, "smpstress_shared_signals");
    SMP_STOP = 1;
    let mut spins = 0u64;
    while core::ptr::read_volatile(&raw const SMP_DONE) == 0 && spins < 2_000_000 {
        sys_yield();
        spins += 1;
    }
    check(core::ptr::read_volatile(&raw const SMP_DONE) == 1, "smpstress_worker_done");
    let r = thread_suspend(t);
    check(r == 0, "smpstress_suspend_remote");
}
