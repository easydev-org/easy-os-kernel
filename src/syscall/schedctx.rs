//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// SchedControl / SchedContext
// ---------------------------------------------------------------------------

pub(super) fn decode_sched_control_invocation(a: &Args, core: u64, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if a.label as u32 != INV_SCHEDCONTROLCONFIGUREFLAGS { return Err(SE_ILLEGAL_OPERATION); }
    if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
    // seL4 schedcontrol.c decodeSchedControl_ConfigureFlags: the budget and
    // period arguments are in microseconds; convert with usToTicks. Error
    // checks follow seL4's order: budget range, period range, MIN_BUDGET,
    // budget <= period, target cap type, extra_refills range.
    let budget_us = get_arg(tid, 0);
    let period_us = get_arg(tid, 1);
    let extra_refills = get_arg(tid, 2);
    let badge = get_arg(tid, 3);
    let flags = get_arg(tid, 4);
    // seL4 RangeError fields: rangeErrorMin = MIN_BUDGET_US (easyos WCET is
    // 1 tick, converted to microseconds like seL4's getKernelWcetUs-derived
    // MIN_BUDGET_US), rangeErrorMax = MAX_PERIOD_US / period_us.
    let min_budget_us = crate::clock::ticks_to_us(MIN_BUDGET_TICKS).max(1);
    if budget_us > MAX_PERIOD_US {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    let budget_ticks = crate::clock::us_to_ticks(budget_us);
    if period_us > MAX_PERIOD_US {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    let period_ticks = crate::clock::us_to_ticks(period_us);
    if budget_ticks < MIN_BUDGET_TICKS {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    if period_ticks < MIN_BUDGET_TICKS {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    if budget_ticks > period_ticks {
        error::set_range_error(min_budget_us, period_us);
        return Err(SE_RANGE_ERROR);
    }
    let target = extra.caps[0];
    let (sc_id, size_bits) = match target.kind() {
        ObjKind::SchedContext(id, sb) => (id, sb),
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    // seL4 refill_absolute_max(targetCap): depends on the SC object size.
    // extra_refills + MIN_REFILLS(2) is the refill capacity.
    let max_refills = object::sc_absolute_max_refills(size_bits);
    if max_refills < 2 || extra_refills > max_refills - 2 {
        error::set_range_error(0, max_refills.saturating_sub(2));
        return Err(SE_RANGE_ERROR);
    }
    let refill_cap = (extra_refills + 2) as u8;
    // seL4 round-robin hack: budget == period is stored with period 0 (the
    // budget is always ready to be refilled and the thread stays runnable).
    let (budget, period) = if budget_ticks == period_ticks {
        (budget_ticks, 0u64)
    } else {
        (budget_ticks, period_ticks)
    };
    let bound = object::sc_bound_task(sc_id);
    let bound_tid = if bound > 0 && (bound as usize) < sched::task_count() { bound as usize } else { 0 };
    // seL4 invokeSchedControl_ConfigureFlags:
    //   * budget == period           -> refill_new(..., period 0)
    //   * active SC + runnable bound -> refill_update(period, budget, max_refills)
    //                                   (preserve the current refill/bandwidth)
    //   * otherwise                  -> refill_new(max_refills, budget, period)
    // and set scCore = core, migrating the bound TCB.
    let active_and_runnable = bound_tid != 0 && {
        let t = sched::task_ref(bound_tid);
        t.sc_obj == sc_id && sched::is_runnable_state(t.state)
            && object::sc_core(sc_id) == core
    };
    if budget_ticks == period_ticks {
        // seL4: budget == period -> refill_new(target, MIN_REFILLS, budget, 0)
        // (round robin always uses exactly the minimum two refills).
        let _ = object::sc_configure_refills(sc_id, budget_ticks, 0, 2);
    } else if active_and_runnable {
        // refill_update: keep the remaining budget/refill phase of the active SC
        // and only replace the period and maximum refill count.
        let _ = object::sc_update_refill_params(sc_id, budget_ticks, period_ticks, refill_cap);
    } else {
        let _ = object::sc_configure_refills(sc_id, budget_ticks, period_ticks, refill_cap);
    }
    object::sc_set_badge(sc_id, badge);
    object::sc_set_sporadic(sc_id, (flags & SCHEDCONTEXT_SPORADIC) != 0);
    object::sc_set_core(sc_id, core);
    // If bound to a task, propagate the new budget/period and migrate it to
    // the SC's core (seL4 migrateTCB).
    if bound_tid != 0 {
        sched::set_pref_cpu_pub(bound_tid, core as u8);
        if !active_and_runnable {
            sched::bind_sc_refills_pub(bound_tid, sc_id, budget, period);
        }
        if bound_tid != tid { sched::possible_switch_to_pub(bound_tid); }
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

pub(super) fn decode_sched_context_invocation(a: &Args, sc_id: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    match a.label as u32 {
        INV_SCHEDCONTEXTCONSUMED => {
            // seL4 schedContext_updateConsumed: fold in the current thread's
            // uncharged tick counter, return the total, and clear scConsumed.
            // seL4 schedContext_updateConsumed: current thread folds in its
            // uncharged ticks, returns time_t microseconds and clears scConsumed.
            let cur_is_bound = {
                let t = sched::task_ref(tid);
                t.sc_obj == sc_id
            };
            // seL4 schedContext_updateConsumed only converts the already
            // accumulated scConsumed; do not add an extra tick (D13).
            let _ = cur_is_bound;
            let consumed_ticks = object::sc_take_consumed(sc_id);
            let consumed = crate::clock::ticks_to_us(consumed_ticks);
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, consumed);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
            }
            // seL4 invokeSchedContext_Consumed sets the caller Running.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            Ok(())
        }
        INV_SCHEDCONTEXTBIND => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let c = extra.caps[0];
            match c.kind() {
                ObjKind::Tcb(tcb_id) => {
                    if object::sc_bound_task(sc_id) >= 0 || object::tcb_sc(tcb_id) != 0 { return Err(SE_ILLEGAL_OPERATION); }
                    // seL4 decodeSchedContext_Bind: a blocked target TCB requires
                    // a schedulable (released) SC.
                    let btid = object::tcb_bound_tid(tcb_id);
                    if btid > 0 && (btid as usize) < sched::task_count() {
                        let bt = sched::task_ref(btid as usize);
                        let blocked = bt.state == sched::ST_BLOCKED;
                        if blocked && !object::sc_released(sc_id) { return Err(SE_ILLEGAL_OPERATION); }
                    }
                    object::sc_bind(sc_id, object::tcb_bound_tid(tcb_id) as usize);
                    object::tcb_set_sc(tcb_id, sc_id);
                    let bound = object::tcb_bound_tid(tcb_id);
                    if bound > 0 && (bound as usize) < sched::task_count() {
                        if let Some((b, p)) = object::sc_config(sc_id) {
                            sched::bind_sc_refills_pub(bound as usize, sc_id, b, p);
                        }
                        // seL4 schedContext_bindTCB: refill_unblock_check for an
                        // active sporadic SC and enqueue the runnable thread.
                        sched::sc_unblock_check(bound as usize);
                        if sched::is_runnable_state(sched::task_ref(bound as usize).state) {
                            sched::possible_switch_to_pub(bound as usize);
                        }
                    }
                }
                ObjKind::Notification(nid) => {
                    if !object::sc_bind_ntfn(sc_id, nid) { return Err(SE_ILLEGAL_OPERATION); }
                }
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTUNBINDOBJECT => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let c = extra.caps[0];
            match c.kind() {
                ObjKind::Tcb(tcb_id) => {
                    let bound = object::tcb_bound_tid(tcb_id);
                    if object::sc_bound_task(sc_id) != bound { return Err(SE_ILLEGAL_OPERATION); }
                    if bound > 0 && bound as usize == tid { return Err(SE_ILLEGAL_OPERATION); }
                    object::tcb_set_sc(tcb_id, 0);
                    if bound > 0 && (bound as usize) < sched::task_count() { sched::unbind_sc_from_task(bound as usize); }
                    object::sc_unbind_task(if bound > 0 { bound as usize } else { 0 });
                    object::sc_unbind_replies(sc_id);
                    object::sc_complete_yield_to(sc_id);
                }
                ObjKind::Notification(nid) => {
                    if object::notification_sc(nid) != sc_id { return Err(SE_ILLEGAL_OPERATION); }
                    object::sc_unbind_ntfn(sc_id);
                    object::sc_unbind_replies(sc_id);
                    object::sc_complete_yield_to(sc_id);
                }
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTUNBIND => {
            let bound = object::sc_bound_task(sc_id);
            if bound > 0 && bound as usize == tid { return Err(SE_ILLEGAL_OPERATION); }
            if bound > 0 && (bound as usize) < sched::task_count() {
                sched::unbind_sc_from_task(bound as usize);
                object::tcb_set_sc(object::tcb_of_task(bound as usize), 0);
            }
            object::sc_unbind_task(if bound > 0 { bound as usize } else { 0 });
            object::sc_unbind_ntfn(sc_id);
            // seL4 invokeSchedContext_Unbind also detaches pending reply objects.
            object::sc_unbind_replies(sc_id);
            object::sc_complete_yield_to(sc_id);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTYIELDTO => {
            // seL4 decodeSchedContext_YieldTo: the target SC must be bound to a
            // TCB that is not the current thread and whose priority is within
            // the caller's MCP.
            let bound = object::sc_bound_task(sc_id);
            if bound <= 0 || (bound as usize) >= sched::task_count() {
                return Err(SE_ILLEGAL_OPERATION); // inactive SC
            }
            let target = bound as usize;
            if target == tid { return Err(SE_ILLEGAL_OPERATION); } // yield to self
            let cur_mcp = sched::task_ref(tid).mcp as u64;
            let tprio = sched::task_ref(target).prio as u64;
            if tprio > cur_mcp { return Err(SE_ILLEGAL_OPERATION); }
            // invokeSchedContext_YieldTo: make target ready, move it to the
            // front of the ready queue if its priority is lower than ours;
            // otherwise put the caller and target in the queue and resched
            // (the target runs next because we yield to it).
            let cur_prio = sched::task_ref(tid).prio;
            sched::yield_to(tid, target, tprio < cur_prio as u64);
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, 0);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
                t.state = sched::ST_RUNNABLE;
            }
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}
