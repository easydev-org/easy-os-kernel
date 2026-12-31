//! ktest: MCS SchedContext boundaries (bind/unbind/yield-to/timeout endpoint).

use crate::*;

pub(crate) unsafe fn run() {
    run_refill_exhaustion();
    run_round_robin_rotation();
    run_timeout_fault();
    run_time_progress();
    let sc_ctrl = bi(BI_SCHEDCONTROL);

    // 1) SchedControl_ConfigureFlags boundaries.
    let sc_cfg = make_sched_context(8);
    check(!is_err(sc_cfg), "mcs_sc_cfg_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[0, 100, 0, 0, 0], &[sc_cfg]);
    check(r == SE_RANGE_ERROR, "mcs_cfg_zero_budget");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[100, 0, 0, 0, 0], &[sc_cfg]);
    check(r == SE_RANGE_ERROR, "mcs_cfg_zero_period");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[(1u64 << 41), 1u64 << 41, 0, 0, 0], &[sc_cfg]);
    check(r == SE_RANGE_ERROR, "mcs_cfg_budget_too_large");
    let ep0 = make_endpoint();
    check(!is_err(ep0), "mcs_cfg_ep_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10, 1000, 0, 0, 0], &[ep0]);
    check(r == SE_INVALID_CAPABILITY, "mcs_cfg_wrong_cap_type");
    // Sporadic SC with budget < period and extra refills (256-byte SC: 8 extra).
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10_000, 100_000, 2, 0x55, 0], &[sc_cfg]);
    check(r == 0, "mcs_cfg_sporadic_ok");

    // 2) SchedContext_Consumed call returns one MR and clears consumed.
    let r = invoke_caps(sc_cfg, INV_SCHEDCONTEXTCONSUMED, &[], &[]);
    check(r == 0, "mcs_sc_consumed_ok");
    check(mi_length(LAST_TAG) == 1, "mcs_sc_consumed_len1");

    // 3) YieldTo an inactive SC -> IllegalOperation.
    let sc_inactive = make_sched_context(8);
    check(!is_err(sc_inactive), "mcs_sc_inactive_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 100_000, 0, 0, 0], &[sc_inactive]);
    check(r == 0, "mcs_sc_inactive_configure");
    let r = invoke_caps(sc_inactive, INV_SCHEDCONTEXTYIELDTO, &[], &[]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_yieldto_inactive_illegal");

    // 4) Bind an SC to a TCB via TCB_SetSchedParams, then YieldTo self check.
    let tcb = make_tcb();
    check(!is_err(tcb), "mcs_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "mcs_ipb_create");
    let buf_va = IPC_BUF_VA + 11 * 0x1000;
    let r = map_frame(SELF_VSPACE, ipb, buf_va, R_READWRITE, 0);
    check(r == 0, "mcs_ipb_map");
    let r = invoke_caps(tcb, INV_TCBCONFIGURE, &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "mcs_tcb_configure");
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[120, 100], &[SELF_TCB, sc_cfg, 0]);
    check(r == 0, "mcs_tcb_set_sched_params");
    // Double bind of the same SC -> IllegalOperation.
    let tcb2 = make_tcb();
    check(!is_err(tcb2), "mcs_tcb2_create");
    let ipb2 = make_frame();
    check(!is_err(ipb2), "mcs_ipb2_create");
    let buf_va2 = IPC_BUF_VA + 12 * 0x1000;
    let _ = map_frame(SELF_VSPACE, ipb2, buf_va2, R_READWRITE, 0);
    let r = invoke_caps(tcb2, INV_TCBCONFIGURE, &[0, 0, buf_va2], &[SELF_CNODE, SELF_VSPACE, ipb2]);
    check(r == 0, "mcs_tcb2_configure");
    let r = invoke_caps(tcb2, INV_TCBSETSCHEDPARAMS, &[120, 100], &[SELF_TCB, sc_cfg, 0]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_sc_double_bind_illegal");
    // YieldTo a target whose priority exceeds caller MCP -> IllegalOperation.
    // Lower SELF MCP through an authority TCB with MCP=255.
    let auth = make_tcb();
    check(!is_err(auth), "mcs_auth_tcb_create");
    let r = invoke_caps(auth, INV_TCBSETMCPRIORITY, &[255], &[SELF_TCB]);
    check(r == 0, "mcs_auth_mcp255");
    let r = invoke_caps(SELF_TCB, INV_TCBSETMCPRIORITY, &[50], &[auth]);
    check(r == 0, "mcs_self_mcp50");
    let r = invoke_caps(sc_cfg, INV_SCHEDCONTEXTYIELDTO, &[], &[]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_yieldto_mcp_illegal");
    let r = invoke_caps(SELF_TCB, INV_TCBSETMCPRIORITY, &[255], &[auth]);
    check(r == 0, "mcs_self_mcp_restore");

    // 5) Unbind of the current thread's own SC -> IllegalOperation.
    let r = invoke_caps(SELF_SC, INV_SCHEDCONTEXTUNBIND, &[], &[]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_unbind_self_sc_illegal");

    // 6) SchedContext Bind/UnbindObject with a notification.
    let sc_ntfn = make_sched_context(8);
    check(!is_err(sc_ntfn), "mcs_sc_ntfn_create");
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 100_000, 0, 0, 0], &[sc_ntfn]);
    check(r == 0, "mcs_sc_ntfn_configure");
    let nf1 = make_notification();
    check(!is_err(nf1), "mcs_ntfn1_create");
    let nf2 = make_notification();
    check(!is_err(nf2), "mcs_ntfn2_create");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTBIND, &[], &[nf1]);
    check(r == 0, "mcs_sc_bind_ntfn");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTBIND, &[], &[nf2]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_sc_bind_second_ntfn_illegal");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTBIND, &[], &[ep0]);
    check(r == SE_INVALID_CAPABILITY, "mcs_sc_bind_bad_cap");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTUNBINDOBJECT, &[], &[nf2]);
    check(r == SE_ILLEGAL_OPERATION, "mcs_sc_unbind_wrong_ntfn_illegal");
    let r = invoke_caps(sc_ntfn, INV_SCHEDCONTEXTUNBINDOBJECT, &[], &[nf1]);
    check(r == 0, "mcs_sc_unbind_ntfn");

    // 7) TCB_SetTimeoutEndpoint validation.
    let tcb_to = make_tcb();
    check(!is_err(tcb_to), "mcs_timeout_tcb_create");
    let frame_to = make_frame();
    check(!is_err(frame_to), "mcs_timeout_frame_create");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[frame_to]);
    check(r == SE_INVALID_CAPABILITY, "mcs_timeout_bad_cap_rejected");
    let ep_nogrant = cap_mint(ep0, R_SEND, 0);
    check(!is_err(ep_nogrant), "mcs_timeout_ep_nogrant");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[ep_nogrant]);
    check(r == SE_INVALID_CAPABILITY, "mcs_timeout_nogrant_rejected");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[ep0]);
    check(r == 0, "mcs_timeout_set_ok");
    let r = invoke_caps(tcb_to, INV_TCBSETTIMEOUTENDPOINT, &[], &[]);
    check(r == SE_TRUNCATED_MESSAGE, "mcs_timeout_truncated");
}

static mut MCS_SPIN_COUNT: u64 = 0;
static mut MCS_SPIN_STACK: [u8; 8192] = [0; 8192];

/// Sporadic child: spins yielding until its SC budget is exhausted.
#[no_mangle]
pub extern "C" fn mcs_spin_child(_arg: u64) -> ! {
    unsafe {
        loop {
            core::ptr::write_volatile(&raw mut MCS_SPIN_COUNT,
                core::ptr::read_volatile(&raw const MCS_SPIN_COUNT).wrapping_add(1));
            sys_yield();
        }
    }
}

/// Sporadic child with a tiny budget: spins until the budget is exhausted so
/// the kernel delivers a Timeout fault to its timeout endpoint.
#[no_mangle]
pub extern "C" fn mcs_timeout_child(_arg: u64) -> ! {
    unsafe {
        core::ptr::write_volatile(&raw mut MCS_TO_CHILD_RAN, 1);
        // Busy spin (no syscalls) so the PIT tick charges this SC while it is
        // the current thread; the timeout handler then blocks it on the fault.
        loop { core::hint::spin_loop(); }
    }
}
static mut MCS_TO_CHILD_RAN: u64 = 0;
static mut MCS_TO_STACK: [u8; 8192] = [0; 8192];

/// seL4 MCS Timeout fault delivery (`TCB_SetTimeoutEndpoint`): a sporadic
/// thread whose SC budget expires gets a Timeout fault (label 5, MR0 = badge,
/// MR1 = consumed us) delivered to its timeout endpoint; the handler blocks
/// on the fault reply and the parent receives it. This is the mechanism the
/// futex MCS wait (`easy-svc::futex::wait_mcs`) relies on.
pub(crate) unsafe fn run_timeout_fault() {
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let t = make_tcb();
    check(!is_err(t), "mcs_to_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "mcs_to_ipb_create");
    #[cfg(target_arch = "riscv64")]
    let buf = arch::DATA_VA + 0x9000;
    #[cfg(not(target_arch = "riscv64"))]
    let buf = IPC_BUF_VA + 14 * 0x1000;
    let r = map_frame(SELF_VSPACE, ipb, buf, R_READWRITE, 0);
    check(r == 0, "mcs_to_ipb_map");
    let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "mcs_to_configure");
    let sc = make_sched_context(8);
    check(!is_err(sc), "mcs_to_sc_create");
    // budget 30 ms, period 400 ms (sporadic: budget < period).
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[30_000, 400_000, 0, 0, 0], &[sc]);
    check(r == 0, "mcs_to_sc_configure");
    let r = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    check(r == 0, "mcs_to_bind_sc");
    // Timeout endpoint with SEND|GRANT: seL4 valid_fault_handler requires
    // grant (or grant_reply) on an endpoint timeout handler.
    let tep0 = make_endpoint();
    check(!is_err(tep0), "mcs_to_ep_create");
    let tep = cap_mint(tep0, R_SEND | R_GRANT, 0);
    check(!is_err(tep), "mcs_to_ep_mint");
    let r = invoke_caps(t, INV_TCBSETTIMEOUTENDPOINT, &[], &[tep]);
    check(r == 0, "mcs_to_set_endpoint");
    let top = ((&raw mut MCS_TO_STACK as usize) + 8192 - 16) & !15usize;
    write_thread_entry(t, mcs_timeout_child as *const () as usize as u64, top as u64);
    core::ptr::write_volatile(&raw mut MCS_TO_CHILD_RAN, 0);
    let r = thread_resume(t);
    check(r == 0, "mcs_to_resume");
    // Wait until the child actually runs (it sets MCS_TO_CHILD_RAN first).
    let mut spins0 = 0u64;
    while core::ptr::read_volatile(&raw const MCS_TO_CHILD_RAN) == 0 && spins0 < 200_000 {
        sys_yield(); spins0 += 1;
    }
    check(core::ptr::read_volatile(&raw const MCS_TO_CHILD_RAN) == 1, "mcs_to_child_ran");
    // Block on the timeout endpoint: the child spins on the CPU until its
    // budget expires; the kernel then sends the Timeout fault to `tep`, which
    // wakes this blocked receiver.
    // seL4 MCS Recv needs a Reply object cap in the reply register; the Timeout
    // fault send is a non-call fault IPC (do_call=false), so a plain Wait
    // (SYS_WAIT, no reply phase) receives it.
    // Receive on the original endpoint cap (full rights): the minted `tep`
    // above has only SEND|GRANT for TCB_SetTimeoutEndpoint and cannot receive.
    let o = syscall_raw(SYS_WAIT, tep0, 0, [0; 4], 0, 0);
    let label = mi_label(o.info);
    check(label == 5, "mcs_to_fault_timeout_label");
    check(o.mr[0] == 0, "mcs_to_fault_badge");
    check(o.mr[1] > 0, "mcs_to_fault_consumed_nonzero");
    let _ = thread_suspend(t);
}

/// seL4 MCS refill-queue semantics: a sporadic SC's budget is charged into
/// the refill queue each tick; once exhausted the thread is postponed until
/// the next refill period, then replenished and runs again.
pub(crate) unsafe fn run_refill_exhaustion() {
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let t = make_tcb();
    check(!is_err(t), "mcs_refill_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "mcs_refill_ipb_create");
    let buf = IPC_BUF_VA + 13 * 0x1000;
    let r = map_frame(SELF_VSPACE, ipb, buf, R_READWRITE, 0);
    check(r == 0, "mcs_refill_ipb_map");
    let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "mcs_refill_configure");
    let sc = make_sched_context(8);
    check(!is_err(sc), "mcs_refill_sc_create");
    // budget 30 ms (3 ticks), period 200 ms (20 ticks) at 100 Hz.
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[30_000, 200_000, 0, 0, 0], &[sc]);
    check(r == 0, "mcs_refill_sc_configure");
    let r = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    check(r == 0, "mcs_refill_bind");
    let top = ((&raw mut MCS_SPIN_STACK as usize) + 8192 - 16) & !15usize;
    write_thread_entry(t, mcs_spin_child as *const () as usize as u64, top as u64);
    core::ptr::write_volatile(&raw mut MCS_SPIN_COUNT, 0);
    let r = thread_resume(t);
    check(r == 0, "mcs_refill_resume");

    // Let the child run; it should have consumed budget and executed.
    let mut spins = 0u64;
    while core::ptr::read_volatile(&raw const MCS_SPIN_COUNT) == 0 && spins < 200_000 {
        sys_yield(); spins += 1;
    }
    let first = core::ptr::read_volatile(&raw const MCS_SPIN_COUNT);
    check(first > 0, "mcs_refill_child_ran");

    // Wait for budget exhaustion to be visible: the counter stops advancing
    // while the parent yields (child postponed in its release period).
    let mut stable_spins = 0u64;
    let mut prev = first;
    let mut stopped = false;
    spins = 0;
    while spins < 2_000_000 {
        sys_yield();
        let cur = core::ptr::read_volatile(&raw const MCS_SPIN_COUNT);
        if cur == prev {
            stable_spins += 1;
        } else {
            stable_spins = 0;
            prev = cur;
        }
        if stable_spins > 2000 { stopped = true; break; }
        spins += 1;
    }
    check(stopped, "mcs_refill_budget_exhausted");
    let exhausted_count = core::ptr::read_volatile(&raw const MCS_SPIN_COUNT);

    // The child must stay postponed until its next refill period elapses,
    // then be replenished and run again.
    let mut resumed = false;
    spins = 0;
    while spins < 5_000_000 {
        sys_yield();
        if core::ptr::read_volatile(&raw const MCS_SPIN_COUNT) > exhausted_count {
            resumed = true;
            break;
        }
        spins += 1;
    }
    check(resumed, "mcs_refill_replenished_and_ran");
    let _ = thread_suspend(t);
}

static mut MCS_EQ_COUNT: u64 = 0;
static mut MCS_EQ_STACK: [u8; 8192] = [0; 8192];

/// Equal-priority round-robin peer: keeps counting while yielding.
#[no_mangle]
pub extern "C" fn mcs_rr_peer(_arg: u64) -> ! {
    unsafe {
        loop {
            core::ptr::write_volatile(&raw mut MCS_EQ_COUNT,
                core::ptr::read_volatile(&raw const MCS_EQ_COUNT).wrapping_add(1));
            sys_yield();
        }
    }
}

/// seL4 MCS round-robin: two threads at the same priority both make progress
/// (SCHED_APPEND_CURRENT_TCB rotation on yield and on timeslice end).
pub(crate) unsafe fn run_round_robin_rotation() {
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let t = make_tcb();
    check(!is_err(t), "mcs_rr_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "mcs_rr_ipb_create");
    let buf = IPC_BUF_VA + 14 * 0x1000;
    let r = map_frame(SELF_VSPACE, ipb, buf, R_READWRITE, 0);
    check(r == 0, "mcs_rr_ipb_map");
    let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "mcs_rr_configure");
    let sc = make_sched_context(8);
    check(!is_err(sc), "mcs_rr_sc_create");
    // round robin: budget == period
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[100_000, 100_000, 0, 0, 0], &[sc]);
    check(r == 0, "mcs_rr_sc_configure");
    let r = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    check(r == 0, "mcs_rr_bind");
    let top = ((&raw mut MCS_EQ_STACK as usize) + 8192 - 16) & !15usize;
    write_thread_entry(t, mcs_rr_peer as *const () as usize as u64, top as u64);
    core::ptr::write_volatile(&raw mut MCS_EQ_COUNT, 0);
    let r = thread_resume(t);
    check(r == 0, "mcs_rr_resume");
    // Both the root and the equal-priority peer must make progress: yield
    // enough times for the peer to be scheduled and count.
    let mut spins = 0u64;
    while core::ptr::read_volatile(&raw const MCS_EQ_COUNT) == 0 && spins < 200_000 {
        sys_yield(); spins += 1;
    }
    check(core::ptr::read_volatile(&raw const MCS_EQ_COUNT) > 0, "mcs_rr_peer_progress");
    let _ = thread_suspend(t);
}


/// P0 regression: with the MCS one-shot deadline timer (setNextInterrupt), the
/// kernel clock must still advance while threads yield/sleep — a released
/// release-queue head must be re-armed when its rTime arrives, and the
/// hardware counter time read in user space must progress across a block of
/// yields. Catches a deadline programmed in the past (interrupt storm) or
/// pushed out forever (clock frozen).
pub(crate) unsafe fn run_time_progress() {
    // 1) User-visible hardware time advances over a block of yields while the
    //    peer is a runnable round-robin thread (the common scheduler path).
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let t = make_tcb();
    check(!is_err(t), "mcs_tp_tcb_create");
    let ipb = make_frame();
    check(!is_err(ipb), "mcs_tp_ipb_create");
    #[cfg(target_arch = "riscv64")]
    let buf = arch::DATA_VA + 0xa000;
    #[cfg(not(target_arch = "riscv64"))]
    let buf = IPC_BUF_VA + 11 * 0x1000;
    let r = map_frame(SELF_VSPACE, ipb, buf, R_READWRITE, 0);
    check(r == 0, "mcs_tp_ipb_map");
    let r = invoke_caps(t, INV_TCBCONFIGURE, &[0, 0, buf], &[SELF_CNODE, SELF_VSPACE, ipb]);
    check(r == 0, "mcs_tp_configure");
    let sc = make_sched_context(8);
    check(!is_err(sc), "mcs_tp_sc_create");
    // 10 ms RR slice.
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS, &[10_000, 10_000, 0, 0, 0], &[sc]);
    check(r == 0, "mcs_tp_sc_configure");
    let r = invoke_caps(t, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    check(r == 0, "mcs_tp_bind");
    let top = ((&raw mut MCS_EQ_STACK as usize) + 8192 - 16) & !15usize;
    write_thread_entry(t, mcs_rr_peer as *const () as usize as u64, top as u64);
    core::ptr::write_volatile(&raw mut MCS_EQ_COUNT, 0);
    let r = thread_resume(t);
    check(r == 0, "mcs_tp_resume");
    let ns0 = arch_now_ns();
    let mut spins = 0u64;
    while spins < 300_000 {
        sys_yield();
        spins += 1;
        if core::ptr::read_volatile(&raw const MCS_EQ_COUNT) > 100 { break; }
    }
    let ns1 = arch_now_ns();
    check(core::ptr::read_volatile(&raw const MCS_EQ_COUNT) > 0, "mcs_tp_peer_ran");
    check(ns1 > ns0, "mcs_tp_hwtime_advances");
    let _ = thread_suspend(t);
}
