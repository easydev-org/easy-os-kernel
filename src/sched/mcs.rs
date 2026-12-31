//! seL4 MCS scheduling-context budget accounting (CONFIG_KERNEL_MCS model).
//!
//! Mirrors `ref/sel4` `include/kernel/thread.h` (`updateTimestamp`,
//! `checkBudget`, `checkBudgetRestart`, `commitTime`) and `src/kernel/thread.c`
//! (`chargeBudget`, `endTimeslice`, `handleInterruptEntry`/`handleSyscall`
//! entry) + `src/kernel/sporadic.c` (`refill_budget_check`, `schedule_used`,
//! `refill_unblock_check`).
//!
//! State (per core, seL4 `ksCurTime` / `ksConsumed`):
//!   * `CUR_TIME[core]` — last timestamp the kernel accounted up to (ticks).
//!   * `CONSUMED[core]` — ticks consumed since the last commit (`ksConsumed`).
//!
//! Kernel entries call `update_timestamp()` (accumulates `now - CUR_TIME` into
//! `CONSUMED`), then `check_budget_restart()` (syscalls) or `check_budget()`
//! (interrupt entry / fault entry). Changing the current thread/SC commits
//! (`commit_time`) the pending `CONSUMED` to the outgoing scheduling context.
//!
//! `charge_budget(consumed, can_timeout_fault)`:
//!   * round-robin SC (period == 0): move head -> tail (seL4 `commitTime` /
//!     `chargeBudget` branch);
//!   * sporadic SC (period != 0): `sc_refill_charge(consumed, now, MIN_BUDGET)`
//!     (= seL4 `refill_budget_check`);
//!   then `end_timeslice(can_timeout_fault)`:
//!   * `can_timeout_fault && !round_robin && valid_timeout_handler`:
//!     Timeout fault (`timeout_fault_pub`);
//!   * else if `refill_ready && refill_sufficient`: append current to ready
//!     queue (round-robin / still released);
//!   * else postpone (thread stays runnable but unqueued until `awaken`
//!     re-enqueues it when the head refill is ready again).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::*;

/// Per-core `ksCurTime`: last accounted time (ticks).
static CUR_TIME: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
/// Per-core `ksConsumed`: ticks consumed since the last commit.
static CONSUMED: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
/// Per-core currently programmed one-shot deadline in hardware-counter units
/// (so a later `set_next_interrupt` can only move the deadline earlier, never
/// push an armed timer further out — seL4's ksCurTime + head.rAmount naturally
/// keeps the same absolute deadline as `commitTime` consumes the head).
static PROGRAMMED: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
/// Per-core `ksReprogram` (seL4 thread.c): set when the scheduling state
/// changed (timer IRQ, chargeBudget, postpone); the next schedule() commits
/// ksConsumed (commitTime) and reprograms the one-shot timer.
static REPROGRAM: [AtomicBool; MAX_CORES] = [const { AtomicBool::new(false) }; MAX_CORES];

#[inline]
fn core_idx() -> usize { crate::smp::this_cpu() & (MAX_CORES - 1) }

/// seL4 `ksCurTime`: current accounted time for the calling core.
#[inline]
pub fn cur_time() -> u64 { CUR_TIME[core_idx()].load(Ordering::Relaxed) }

/// Initialise the calling core's MCS clock (seL4 boot: `ksCurTime =
/// getCurrentTime()`); called from the scheduler boot and AP bring-up.
pub fn init_core() {
    let c = core_idx();
    CUR_TIME[c].store(crate::clock::now(), Ordering::Relaxed);
    CONSUMED[c].store(0, Ordering::Relaxed);
}

/// seL4 `updateTimestamp`: advance `ksCurTime` to `now` (the hardware tick
/// counter) and accumulate the delta into `ksConsumed`.
pub fn update_timestamp() -> u64 {
    let c = core_idx();
    let now = crate::clock::now();
    let prev = CUR_TIME[c].swap(now, Ordering::Relaxed);
    let consumed = now.saturating_sub(prev);
    if consumed != 0 { CONSUMED[c].fetch_add(consumed, Ordering::Relaxed); }
    now
}

/// seL4 `ksConsumed` for the calling core (debug/accounting helper).
#[inline]
pub fn consumed() -> u64 { CONSUMED[core_idx()].load(Ordering::Relaxed) }

/// Clear the per-core consumed counter (tests / reset).
pub fn clear_consumed() { CONSUMED[core_idx()].store(0, Ordering::Relaxed); }

/// Take and clear the per-core `ksConsumed` (seL4 reads it in handleYield).
pub fn take_consumed() -> u64 { CONSUMED[core_idx()].swap(0, Ordering::Relaxed) }

/// True when the bound SC is a round-robin SC (period == 0).
#[inline]
fn is_round_robin(sc: u64) -> bool {
    sc != 0 && crate::object::sc_live(sc) && crate::object::sc_sporadic_period(sc) == 0
}

/// Set this core's `ksReprogram` (seL4 `ksReprogram = true`).
#[inline]
pub fn set_reprogram() { REPROGRAM[core_idx()].store(true, Ordering::Relaxed); }
#[inline]
pub fn take_reprogram() -> bool { REPROGRAM[core_idx()].swap(false, Ordering::Relaxed) }

/// seL4 `commitTime`: charge `ksConsumed` to the current SC's refill queue and
/// add it to `scConsumed`; reset `ksConsumed`.
pub fn commit_time(now: u64) -> u64 { commit_time_for(cur_tid(), now) }

pub fn commit_time_for(tid: usize, now: u64) -> u64 {
    let c = core_idx();
    let consumed = CONSUMED[c].swap(0, Ordering::Relaxed);
    if tid == 0 || !valid_tid(tid) { return consumed; }
    let t = task_ref(tid);
    let sc = t.sc_obj;
    if sc == 0 || !crate::object::sc_live(sc) { return consumed; }
    if consumed == 0 { return 0; }
    if is_round_robin(sc) {
        // seL4 commitTime (isRoundRobin): head.rAmount -= consumed;
        // tail.rAmount += consumed (the two refills are HEAD = available and
        // TAIL = consumed accounting).
        let _ = crate::object::sc_round_robin_charge(sc, consumed);
    } else {
        let _ = crate::object::sc_refill_charge(sc, consumed, now, crate::abi::MIN_BUDGET_TICKS);
    }
    crate::object::sc_charge_consumed(sc, consumed);
    consumed
}

/// seL4 `sc_active(sc)`: the SC has a configured refill list
/// (`scRefillMax > 0`); an unconfigured SC has no budget to check.
fn sc_active(sc: u64) -> bool {
    if !crate::object::sc_live(sc) { return false; }
    crate::object::sc_sporadic_period(sc) != 0 || crate::object::sc_refill_head(sc).is_some()
}

/// seL4 `validTimeoutHandler(tptr)`: the timeout handler CTE cap is an
/// endpoint cap (seL4 include/kernel/faulthandler.h: `cap_get_capType(
/// timeoutHandlerCap) == cap_endpoint_cap`). The TCB CTE slot holds the
/// installed capability; a never-installed slot is null. The endpoint's
/// send/grant rights were checked by `validFaultHandler` at install time
/// (`TCB_SetTimeoutEndpoint`).
#[inline]
pub(crate) fn valid_timeout_handler(tid: usize) -> bool {
    let t = task_ref(tid);
    if t.tcb_obj == 0 { return false; }
    let cap = crate::object::tcb_slot(t.tcb_obj, crate::cap::TCB_TIMEOUT_HANDLER);
    matches!(cap.kind(), crate::cap::ObjKind::Endpoint(_))
}

/// seL4 `endTimeslice(can_timeout_fault)`: deliver a Timeout fault to a valid
/// timeout handler, else append the current thread to its ready queue when
/// the SC is ready+sufficient, else postpone it (leave it for `awaken`).
fn end_timeslice(tid: usize, now: u64, can_timeout_fault: bool) {
    let t = task_ref(tid);
    let sc = t.sc_obj;
    let round_robin = sc != 0 && crate::object::sc_live(sc) && t.sc_period() == 0;
    if can_timeout_fault && !round_robin && valid_timeout_handler(tid) {
        let badge = if sc != 0 { crate::object::sc_badge(sc) } else { 0 };
        crate::syscall::timeout_fault_pub(tid, badge);
        return;
    }
    // seL4 `sc_active`: an unconfigured SC (no refill list) has no budget to
    // wait for; endTimeslice then takes the "apply round robin / append"
    // branch instead of postponing a thread that could never be awakened.
    let released = sc == 0 || !crate::object::sc_live(sc) || !sc_active(sc)
        || (crate::object::sc_refill_ready(sc, now) && crate::object::sc_refill_sufficient(sc));
    if released && valid_tid(tid) && is_runnable_state(task_ref(tid).state) {
        // SCHED_APPEND_CURRENT_TCB: dequeue (if queued), append to the tail.
        if task_ref(tid).sched_queued { rq_remove_locked(tid); }
        rq_append_enqueue_locked(tid);
        request_resched();
    } else if valid_tid(tid) && is_runnable_state(task_ref(tid).state) {
        // seL4 postpone(sc): tcbSchedDequeue(tcb); tcbReleaseEnqueue(tcb).
        postpone(tid);
    }
}

/// seL4 `postpone(sc)`: remove the thread from its ready queue and put it in
/// the per-core release queue (sorted by refill head rTime); `awaken` moves
/// it back when its refill is ready.
pub fn postpone(tid: usize) {
    if !valid_tid(tid) { return; }
    if task_ref(tid).sched_queued { rq_remove_locked(tid); }
    rel_enqueue_locked(tid);
}

/// seL4 `chargeBudget(consumed, canTimeoutFault)`.
pub fn charge_budget(tid: usize, consumed: u64, can_timeout_fault: bool) -> u64 {
    if tid == 0 || !valid_tid(tid) { return 0; }
    let sc = task_ref(tid).sc_obj;
    // Callers update timestamps first (MCS_DO_IF_BUDGET / timer_check /
    // handleYield), so `cur_time()` is the reference time. Do NOT clamp with
    // wall clock::now here: any drift between the cached time and the live
    // counter would make `now` jump ahead of the SC refill schedule.
    let now = cur_time();

    if sc != 0 && crate::object::sc_live(sc) {
        if is_round_robin(sc) {
            // seL4 chargeBudget (isRoundRobin): head.rAmount += tail.rAmount;
            // tail.rAmount = 0 (the consumed accounting folds back; the
            // round-robin budget is never depleted).
            let _ = crate::object::sc_refill_charge(sc, 0, now, crate::abi::MIN_BUDGET_TICKS);
        } else if consumed > 0 {
            let _ = crate::object::sc_refill_charge(sc, consumed, now, crate::abi::MIN_BUDGET_TICKS);
        }
        crate::object::sc_charge_consumed(sc, consumed);
    }
    CONSUMED[core_idx()].store(0, Ordering::Relaxed);
    set_reprogram();
    if is_runnable_state(task_ref(tid).state) {
        end_timeslice(tid, now, can_timeout_fault);
        request_resched();
    }
    consumed
}

/// seL4 `checkBudget()`: true when the current SC can cover the pending
/// `ksConsumed` (and the domain is not expired); otherwise `chargeBudget`
/// (which may deliver a Timeout fault) and false.
pub fn check_budget() -> bool {
    let tid = cur_tid();
    if tid == 0 || !valid_tid(tid) { return true; }
    let sc = task_ref(tid).sc_obj;
    let now = cur_time();
    let consumption = CONSUMED[core_idx()].load(Ordering::Relaxed);
    if sc == 0 || !crate::object::sc_live(sc) || !sc_active(sc) {
        return true;
    }
    // seL4 refill_sufficient(sc, ksConsumed): head budget >= consumed +
    // MIN_BUDGET (round-robin: head+tail always covers the configured budget).
    // seL4 refill_sufficient(sc, ksConsumed): refill_capacity(sc, usage) >=
    // MIN_BUDGET, i.e. head.rAmount - usage >= MIN_BUDGET, the same check for
    // round-robin and sporadic SCs.
    let sufficient = header_remaining_sufficient(sc, consumption);
    let ready = crate::object::sc_refill_ready(sc, now);
    if sufficient && ready { return true; }
    // seL4 chargeBudget(ksConsumed, true): may deliver a Timeout fault.
    charge_budget(tid, consumption, true);
    false
}

/// `refill_sufficient(sc, usage)` for a sporadic SC: head.rAmount >= usage +
/// MIN_BUDGET (seL4 `refill_capacity(sc, usage) >= MIN_BUDGET`).
fn header_remaining_sufficient(sc: u64, usage: u64) -> bool {
    match crate::object::sc_refill_head(sc) {
        Some((_, amount)) => amount >= usage.saturating_add(crate::abi::MIN_BUDGET_TICKS),
        None => false,
    }
}

/// seL4 `checkBudgetRestart()`: `checkBudget()`, and when it returns false and
/// the thread is still runnable set `ThreadState_Restart` (the syscall body is
/// skipped; the thread restarts once its budget is replenished).
pub fn check_budget_restart() -> bool {
    let ok = check_budget();
    if !ok {
        let tid = cur_tid();
        if tid != 0 && valid_tid(tid) && is_runnable_state(task_ref(tid).state) {
            task_mut(tid).state = ST_RESTART;
        }
    }
    ok
}

/// seL4 `awaken()`: while the release queue head is ready (`rTime <= now`),
/// `tcbReleaseDequeue` it and `possibleSwitchTo` (enqueue on the ready queue).
/// Returns true when at least one TCB was moved back to the ready queue.
pub fn awaken(now: u64) -> bool {
    let _l = crate::sync::SCHED.lock();
    awaken_locked(now)
}

fn awaken_locked(now: u64) -> bool {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    let mut woke = false;
    while rel_head_ready_locked(c, now) {
        let head = unsafe { REL_HEAD_GET(c) };
        let Some(tid) = rq_dec_u32(head) else { break };
        rel_remove_locked(tid);
        if valid_tid(tid) && is_runnable_state(task_ref(tid).state) {
            rq_enqueue_locked(tid);
            woke = true;
        }
    }
    woke
}

/// seL4 `setNextInterrupt()` (src/kernel/thread.c): program this core's timer
/// to the earliest of
///   * the current thread's SC head refill deadline (`ksCurTime + head.rAmount`),
///   * the release queue head's ready time,
///   * the domain-schedule expiry (when a multi-domain schedule is configured).
/// The deadline is converted back to the hardware counter and written with
/// `setDeadline` (x86 TSC-deadline MSR / aarch64 CNTP_CVAL / riscv mtimecmp).
pub fn set_next_interrupt() {
    let _l = crate::sync::SCHED.lock();
    set_next_interrupt_locked();
}

pub(crate) fn set_next_interrupt_locked() {
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    let now = cur_time();
    let mut next = next_interrupt_locked(c, now);
    if next == u64::MAX {
        // Idle (no SC, empty release queue): wake on the next domain tick or a
        // 10 ms safety deadline so idle time still makes progress.
        next = now.saturating_add(crate::clock::us_to_ticks(10_000));
    }
    // seL4 `setDeadline(next_interrupt - getTimerPrecision())`: convert the
    // tick delta to hardware-counter units relative to the live counter.
    let prec = 1u64;
    let delta_ticks = next.saturating_sub(now).saturating_sub(prec).max(1);
    let delta_cnt = crate::clock::ticks_to_counter_delta(delta_ticks).max(1);
    let now_cnt = crate::clock::counter_now();
    let dl = now_cnt.wrapping_add(delta_cnt);
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    let prev = PROGRAMMED[c].load(Ordering::Relaxed);
    // Keep an already-armed earlier deadline: reprogramming from a fresh
    // "now + budget" would otherwise push the timer out on every schedule().
    if prev == 0 || dl < prev {
        PROGRAMMED[c].store(dl, Ordering::Relaxed);
        crate::arch::set_deadline_ticks(dl);
    }
}

/// seL4 `handleInterruptEntry` MCS accounting + `handleSyscall` entry
/// equivalent used by the timer ISR: advance the clock and run `checkBudget`.
/// Returns true when the caller must reschedule (budget expired / Timeout
/// fault delivered or thread postponed).
pub fn timer_check() -> bool {
    // The one-shot timer fired: the deadline is consumed.
    let c = crate::smp::this_cpu() & (MAX_CORES - 1);
    PROGRAMMED[c].store(0, Ordering::Relaxed);
    update_timestamp();
    let ok = check_budget();
    let woke = awaken(cur_time());
    // seL4 IRQTimer sets ksReprogram and handleInterruptEntry() always runs
    // schedule(): commit ksConsumed to the SC and reprogram the deadline.
    set_reprogram();
    request_resched();
    !ok || woke
}
