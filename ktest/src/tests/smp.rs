//! ktest sections: smp.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    // 20) SMP: CPU topology visible to ring 3 + a task pinned to core 1 runs
    //     there (TCB_SET_AFFINITY), reports its actual core (TCB_CORE_ID) and
    //     exits; this proves APs are online and the per-core scheduler works.
    {
        let ncpu = invoke0(inv(SELF_TCB, TCB_CPU_COUNT));
        check(ncpu >= 2, "smp_cpu_count_ge_2");
        check(invoke0(inv(SELF_TCB, TCB_CORE_ID)) == 0, "smp_bsp_core_id_0");
        SMP_DONE = 0;
        SMP_RESULT = 0xdead;
        let ts = new_thread(smp_worker as usize as u64);
        check(ts != 0 && !is_err(ts), "smp_worker_create");
        check(wait_blocked(ts), "smp_worker_parked");
        check(invoke1(inv(tcb_slot(ts), TCB_SET_AFFINITY), 1) == 0, "smp_set_affinity_core1");
        check(is_err(invoke1(inv(tcb_slot(ts), TCB_SET_AFFINITY), 99)), "smp_set_affinity_bad_cpu_refused");
        thread_unpark(ts);
        let mut spins = 0u64;
        while SMP_DONE == 0 && spins < 2_000_000 { sys0(SYS_YIELD); spins += 1; }
        check(SMP_DONE == 1, "smp_worker_ran");
        check(SMP_RESULT == 1, "smp_worker_ran_on_core1");
        check(invoke0(inv(tcb_slot(ts), TCB_TASK_KILL)) == 0, "smp_worker_kill");

        // 20b) A task built via TCB_CREATE (own VSpace) can be pinned to core 1
        // and runs there to completion; proves affinity works for non-shared
        // VSpace tasks too.
        let (vs_t, t_t) = make_vspace_task(mc::EXIT9);
        check(!is_err(vs_t) && !is_err(t_t) && t_t != 0, "smp_vspace_task_create");
        check(invoke1(inv(tcb_slot(t_t), TCB_SET_AFFINITY), 1) == 0, "smp_vspace_task_affinity");
        check(invoke0(inv(tcb_slot(t_t), TCB_TASK_START)) == 1, "smp_vspace_task_start");
        check(sys1(SYS_WAIT, tcb_slot(t_t)) == 9, "smp_vspace_task_runs_core1");
    }


    // 20c) issue #23: a fresh (previously non-present) mapping installed into a
    // VSpace WHILE another core runs a task in that VSpace must become visible on
    // that core without a synchronous per-page shootdown (fresh maps only bump
    // the generation). The child (pinned to core 1) faults on DATA_VA; the parent
    // (core 0) maps a fresh frame there, resumes it, and the child reads 0x5a.
    #[cfg(target_arch = "x86_64")]
    {
        let (vs_m, t_m) = make_vspace_task(mc::READ_DATA);
        check(!is_err(vs_m) && !is_err(t_m) && t_m != 0, "fresh_xcore_task_create");
        let nm = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let nm_id = invoke0(inv(nm, CAP_OBJID));
        check(!is_err(nm) && !is_err(nm_id), "fresh_xcore_faultep");
        check(invoke1(inv(tcb_slot(t_m), TCB_SET_FAULT_ENDPOINT), nm) == 0, "fresh_xcore_bind_faultep");
        check(invoke1(inv(tcb_slot(t_m), TCB_SET_AFFINITY), 1) == 0, "fresh_xcore_affinity");
        check(invoke0(inv(tcb_slot(t_m), TCB_TASK_START)) == 1, "fresh_xcore_start");
        let mut mw = [0u64; 8];
        let mut mb = 0u64;
        let mn = sys4(SYS_RECVV, nm_id, (&raw mut mw) as u64, 8, (&raw mut mb) as u64) as usize;
        check(mn == 4 && mw[0] == TF_EVENT_FAULT && mb == t_m, "fresh_xcore_fault_event");
        let evf = mw[0];
        let faf = mw[1];
        check(evf == TF_EVENT_FAULT && faf == arch::DATA_VA, "fresh_xcore_child_faulted");
        // While the child sits parked on core 1 (its VSpace is NOT current on
        // core 0 and the child is not running, but the VSpace is still "in use"
        // by that core), map a FRESH page from core 0 and resume the child.
        let f = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(f), "fresh_xcore_frame");
        let fva = invoke0(inv(f, FRAME_MAP));
        check(!is_err(fva) && fva != 0, "fresh_xcore_frame_map");
        *(fva as *mut u64) = 0x5a;
        let _ = invoke0(inv(f, FRAME_UNMAP));
        check(invoke3(inv(vs_m, VSPACE_MAP), f, arch::DATA_VA, R_READ | R_WRITE) == 0,
              "fresh_xcore_map");
        check(sys1(SYS_REPLY, 0) == 0, "fresh_xcore_resume");
        // With no delegation toggle, the child's exit syscall runs in-kernel and
        // reports the freshly mapped value (0x5a) as its exit code.
        let eve = sys1(SYS_WAIT, tcb_slot(t_m));
        check(eve == 0x5a, "fresh_xcore_child_read_fresh_map");
        let _ = invoke0(inv(tcb_slot(t_m), TCB_TASK_KILL));
        let _ = invoke0(inv(nm, CAP_DELETE));
    }


}
