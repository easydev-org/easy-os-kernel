//! ktest: SMP basics.

use crate::*;

pub(crate) unsafe fn run() {
    let nodes = bi(BI_NUM_NODES);
    check(nodes >= 1, "smp_num_nodes");
    // DebugGetThreadAffinity returns the current CPU of a TCB.
    let o = syscall_raw(SYS_DEBUG_GET_THREAD_AFFINITY, SELF_TCB, 0, [0; 4], 0, 0);
    check(o.cap < 8, "smp_affinity");
}
