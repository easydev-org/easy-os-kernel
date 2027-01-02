//! seL4 fastpath: `fastpath_call`, `fastpath_reply_recv` and
//! `fastpath_signal` (CONFIG_SIGNAL_FASTPATH).
//!
//! Mirrors `src/fastpath/fastpath.c`: the common same-core Endpoint
//! Call + ReplyRecv round-trip is handled without the generic invocation
//! decoder, without the run-queue round trip (direct `switchToThread_fp`), and
//! without materialising the full 120-word message buffer. Anything that does
//! not satisfy the fastpath preconditions falls back to the slow path
//! unchanged, so the ABI/semantics are exactly the slow path's.

use super::*;
use crate::abi::*;
use crate::regs;

/// Fastpath precondition for a message: length <= 4 MRs and no extra caps
/// (seL4 `fastpath_mi_check`).
#[inline]
fn mi_ok(info: u64) -> bool {
    let len = mi_length(mi_from_word(info));
    len <= MR_COUNT as u64 && mi_extra_caps(info) == 0
}

/// seL4 `fastpath_call`: current thread `tid` calls endpoint `cptr` with
/// message info `info`, using the reply object in `reply_cptr`.
/// Returns true if handled (the caller must return to user mode directly);
/// false means "take the slow path" with no state modified.
#[inline(always)]
pub(crate) fn fastpath_call(tid: usize, cptr: u64, info: u64) -> bool {
    if !mi_ok(info) { return false; }
    let tbase = tasks_base();
    let cur = unsafe { task_at(tbase, tid) };
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }

    // Fast capability lookup (root CNode, radix 12).
    let ep_cap = match crate::cspace::fast_lookup_cap_t(cur, cptr) { Some(c) => c, None => return false };
    if ep_cap.cap_type() != crate::cap::captype::ENDPOINT { return false; }
    if !ep_cap.can_send() || (!ep_cap.can_grant() && !ep_cap.can_grant_reply()) { return false; }
    let ep_id = ep_cap.endpoint_ptr();
    if ep_id == 0 { return false; }

    let _l = crate::sync::sched_lock_nosave();
    let e = ep(ep_id);
    let dest = match e.receivers.peek() { Some(d) => d, None => return false };
    if !valid_tid(dest) { return false; }
    if dest == tid { return false; }
    let dt = unsafe { task_at(tbase, dest) };
    // seL4 MCS: the destination must be blocked on receive and have no
    // pending reply object of its own (its reply object is the one it passed
    // to Recv, which the caller's Call links).
    if dt.state != ST_BLOCKED || dt.blk_kind != BLK_RECV { return false; }
    if dt.fault.ty != FAULT_NULL { return false; }
    if dt.pref_cpu as usize != core { return false; }
    if dt.domain != cur.domain { return false; }
    // seL4 fastpath_call: destination VTable root must be valid + mapped.
    if crate::object::tcb_vtable_root_valid_t(dt) == 0 { return false; }
    if dt.bound_ntfn != 0 && crate::object::notification_state(dt.bound_ntfn) == crate::object::NTFN_ACTIVE {
        return false;
    }
    // seL4 MCS fastpath_call: the destination must be passive (no SC), and the
    // reply object it passed to Recv must exist and be linked to it.
    let reply_obj = dt.pending_reply_obj;
    if reply_obj == 0 { return false; }
    if !crate::object::reply_obj_is_fp(reply_obj, dest as i32) { return false; }
    if dt.sc_obj != 0 { return false; }
    // cur.sc_ptr is the cached live ScState (null for an unbound/dead SC);
    // the slow path revalidates, so the fastpath does not re-deref the Entry.
    if cur.sc_obj == 0 || cur.sc_ptr.is_null() { return false; }
    // seL4 fastpath_call: only test isHighestPrio when the destination has a
    // lower priority than the current thread; at >= priority the current
    // thread is already the highest runnable and blocks here.
    if !fastpath_can_pick_prio_t(core, dest, dt, Some(cur.prio)) { return false; }

    // ---- point of no return ----
    // seL4 fastpath_call dequeues the receiver directly (head = next, tail
    // unchanged unless the queue becomes empty). The common case is a
    // single-node queue.
    e.receivers.pop_head_fast(dest);
    let badge = ep_cap.badge();
    let len = mi_length(mi_from_word(info)) as usize;

    // Message transfer (MRs + msgInfo + badge); <= 4 MRs, no extra caps.
    {
        let rt = unsafe { task_mut_at(tbase, dest) };
        for i in 0..len { regs::set_mr(&mut rt.regs, i, regs::get_mr(&cur.regs, i)); }
        regs::set(&mut rt.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(info)), 0, 0, len as u64));
        regs::set(&mut rt.regs, regs::BADGE_REG, badge);
        rt.last_badge = badge;
        rt.pending_reply_obj = 0;
        rt.blk_kind = BLK_NONE;
        rt.blk_obj = 0;
        rt.queued_recv_ep = 0;
        rt.state = ST_RUNNABLE;
    }

    // Link the reply object to the caller: seL4 `reply_set_tcb` only sets the
    // replyTCB pointer; replyCanGrant was already set by the receiver's Recv
    // endpoint cap (receiveIPC) and is preserved.
    {
        let ct = unsafe { task_mut_at(tbase, tid) };
        ct.saved_reply_obj = ct.pending_reply_obj;
        ct.pending_reply_obj = reply_obj;
        ct.state = ST_BLOCKED;
        ct.blk_kind = BLK_REPLY;
        ct.blk_obj = 0;
    }
    // seL4 sendIPC: refill_unblock_check for a sporadic SC becoming active.
    // Round-robin SCs (period == 0) never need refill re-arming. The SC being
    // donated is `cur.sc_obj` (checked live above); read its period before the
    // donation moves it to dest, so no extra Task lookup is needed.
    let donated_sc = cur.sc_obj;
    let donated_period = cur.sc_period();
    // seL4 fastpath_call MCS: the SC is moved to the passive dest, then
    // reply_push(sc, reply) links the reply object as the SC's call-stack
    // head (reply->replySC = sc only for the head).
    fastpath_donate_sc_push_t(tbase, tid, dest, reply_obj);
    if donated_period != 0 {
        crate::object::sc_refill_unblock(donated_sc, crate::clock::now());
    }

    fastpath_switch_to(core, tid, dest);
    #[cfg(target_arch = "x86_64")]
    { drop(_l); super::fastpath_restore(dest); }
    #[cfg(not(target_arch = "x86_64"))]
    { true }
}

/// seL4 `fastpath_reply_recv`: current thread `tid` replies via the reply
/// object in `reply_cptr` and then receives on endpoint `cptr` (ReplyRecv).
/// Returns true if handled; false means "take the slow path" untouched.
#[inline(always)]
pub(crate) fn fastpath_reply_recv(tid: usize, cptr: u64, info: u64, reply_cptr: u64) -> bool {
    if !mi_ok(info) { return false; }
    let tbase = tasks_base();
    let cur = unsafe { task_at(tbase, tid) };
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }

    // Endpoint cap (receive right) and Reply cap: same root CNode, decoded once.
    let (ep_cap, reply_cap) = match crate::cspace::fast_lookup_cap_pair_t(cur, cptr, reply_cptr) {
        Some(v) => v,
        None => return false,
    };
    if ep_cap.cap_type() != crate::cap::captype::ENDPOINT || !ep_cap.can_receive() { return false; }
    let ep_id = ep_cap.endpoint_ptr();
    if ep_id == 0 { return false; }
    if reply_cap.cap_type() != crate::cap::captype::REPLY { return false; }
    let reply_obj = reply_cap.reply_ptr();
    if reply_obj == 0 { return false; }

    // Bound notification pending: seL4 takes the slow path.
    if cur.bound_ntfn != 0 && crate::object::notification_state(cur.bound_ntfn) == crate::object::NTFN_ACTIVE {
        return false;
    }

    let _l = crate::sync::sched_lock_nosave();
    let e = ep(ep_id);
    if !e.senders.is_empty() { return false; }

    // Reply must be linked to the caller, at the head of the call chain, and
    // the caller blocked on reply (seL4 fastpath_reply_recv preconditions).
    // Head-of-call-chain check + caller/SC extraction in one ReplyState read
    // (seL4 fastpath_reply_recv reads reply->replyTCB and reply->replySC).
    let (caller_i, rsc) = {
        let r = crate::object::reply_state_at(reply_obj);
        if r.prev != 0 { return false; }
        let to = r.to();
        if to < 0 { return false; }
        (to, r.sc)
    };
    let caller = caller_i as usize;
    if caller == 0 || caller >= TASKS_LEN.load(Ordering::Relaxed) { return false; }
    if caller == tid { return false; }
    let ct = unsafe { task_at(tbase, caller) };
    if ct.pending_reply_obj != reply_obj || ct.state != ST_BLOCKED || ct.blk_kind != BLK_REPLY {
        return false;
    }
    // A fault reply (seL4 doReplyTransfer -> handleFaultReply) is also handled
    // on this fastpath when the reply has label 0 (the restart label): the
    // reply MRs are copied into the faulted caller's register context exactly
    // like handleFaultReply does, and the caller restarts. A non-zero label
    // makes the caller inactive in seL4, which stays on the slow path.
    let is_fault_reply = ct.fault.ty != FAULT_NULL;
    if is_fault_reply && mi_label(mi_from_word(info)) != 0 { return false; }
    if ct.pref_cpu as usize != core { return false; }
    if ct.domain != cur.domain { return false; }
    // seL4 fastpath_reply_recv: caller VTable root must be valid + mapped.
    if crate::object::tcb_vtable_root_valid_t(ct) == 0 { return false; }
    if ct.saved_reply_obj != 0 { return false; }
    // seL4 MCS fastpath_reply_recv: the reply object must be pushed onto the
    // current thread's SC (donated by the caller), and the caller must be
    // passive (its SC is currently donated to us).
    if rsc == 0 || rsc != cur.sc_obj { return false; }
    if ct.sc_obj != 0 { return false; }
    // The reply phase needs the caller to become the highest-priority
    // runnable thread on this core so we can switch to it directly.
    if !fastpath_can_pick_prio_t(core, caller, ct, None) { return false; }

    // ---- point of no return (seL4 fastpath_reply_recv order) ----
    let len = mi_length(mi_from_word(info)) as usize;
    // Set the server BlockedOnReceive on the endpoint with the reply object and
    // record replyCanGrant from this Recv endpoint cap (seL4 endpoint.c).
    {
        let st = unsafe { task_mut_at(tbase, tid) };
        st.state = ST_BLOCKED;
        st.blk_kind = BLK_RECV;
        st.blk_obj = ep_id;
        st.pending_reply_obj = reply_obj;
        st.queued_recv_ep = ep_id;
    }
    let sc_before = cur.sc_obj;
    let sc_ptr_before = cur.sc_ptr;
    // seL4 ReplyRecv: re-link the reply to the server (BlockedOnReceive with
    // replyCanGrant) and pop it from the SC call stack (validated head) in a
    // single ReplyState pass, then push the server on the endpoint's receive
    // queue.
    crate::object::reply_obj_link_and_pop_head_sc(reply_obj, tid as i32, ep_cap.can_grant(), sc_ptr_before);
    e.receivers.push_valid(tid);
    // Donate the SC back to the caller (schedContext_donate).
    if cur.sc_donated_from == caller as i32 {
        fastpath_return_sc_to_caller_t(tbase, tid, caller);
    } else {
        let _ = return_donated_sc_locked(tid);
    }
    // Reply transfer: unlink the caller from its reply, copy the server's MRs,
    // re-arm a sporadic SC and make the caller runnable in one pass.
    {
        if is_fault_reply {
            // seL4 handleFaultReply: copy the reply MRs into the faulted
            // caller's register context (UnknownSyscall: 18 regs, UserException:
            // 3, Timeout: 19). The label-0 reply always restarts the thread.
            let _ = crate::sched::ipc::handle_fault_reply(caller, tid);
        }
        let ct = unsafe { task_mut_at(tbase, caller) };
        ct.pending_reply_obj = ct.saved_reply_obj;
        ct.saved_reply_obj = 0;
        // A fault reply restarts the caller with the register context written
        // by handleFaultReply (above). It is NOT a normal IPC message: copying
        // the reply MRs into the caller's message registers / msgInfo / badge
        // would overwrite the restored R8/R9/R10/R15/RSI/RDI (seL4
        // doReplyTransfer calls handleFaultReply and returns; no MR copy).
        if !is_fault_reply {
            for i in 0..len { regs::set_mr(&mut ct.regs, i, regs::get_mr(&cur.regs, i)); }
            regs::set(&mut ct.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(info)), 0, 0, len as u64));
            regs::set(&mut ct.regs, regs::BADGE_REG, 0);
            ct.last_badge = 0;
        } else {
            ct.fault = crate::object::FaultInfo::null();
        }
        ct.faulting = false;
        ct.blk_kind = BLK_NONE;
        ct.blk_obj = 0;
        ct.state = ST_RUNNABLE;
        let caller_sc = ct.sc_obj;
        if caller_sc != 0 && !ct.sc_ptr.is_null() && ct.sc_period() != 0 {
            crate::object::sc_refill_unblock(caller_sc, crate::clock::now());
        }
    }

    fastpath_switch_to(core, tid, caller);
    #[cfg(target_arch = "x86_64")]
    { drop(_l); super::fastpath_restore(caller); }
    #[cfg(not(target_arch = "x86_64"))]
    { true }
}


/// seL4 `fastpath_signal` (CONFIG_SIGNAL_FASTPATH): `SysSend` to a
/// Notification cap in the common cases. Mirrors `src/fastpath/fastpath.c`:
///   * Active: OR the badge into the pending identifier and return to the
///     current thread (no scheduling change);
///   * Idle: no bound TCB -> mark active; bound TCB blocked on a receive ->
///     cancel its receive, transfer the badge and make it runnable;
///   * Waiting: dequeue the head waiter, transfer the badge, make it runnable.
/// The thread that continues running is still `tid` (seL4 `restore_user_context`
/// does not switch to `dest`; the woken thread is only enqueued). Returns false
/// (no state modified) when the slow path must run: pending fault, non-Notification
/// cap, missing send right, expired domain, bound TCB not blocked on receive, no
/// schedulable SC (donation / refill-ready cases), cross-core / cross-domain or a
/// higher-priority target, or a bound-receive with a pending reply object.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn fastpath_signal(tid: usize, cptr: u64) -> bool {
    if !fastpath_signal_pre(tid, cptr) { return false; }
    // Point of no return succeeded: seL4 returns to the current thread
    // directly (restore_user_context), which on x86 is fastpath_restore.
    super::fastpath_restore(tid)
}

/// Non-x86: the arch trap-return path (`finish_user_trap`) returns to the
/// current thread when no reschedule is requested (fastpath_signal never sets
/// RESCHED_REQ), so handling the signal is enough.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub(crate) fn fastpath_signal(tid: usize, cptr: u64) -> bool {
    fastpath_signal_pre(tid, cptr)
}

/// Shared precondition + state transition for `fastpath_signal`. Returns true
/// when the signal was handled (the caller must return to user mode without
/// entering the slow path).
#[inline]
pub(crate) fn fastpath_signal_pre(tid: usize, cptr: u64) -> bool {
    let tbase = tasks_base();
    let cur = unsafe { task_at(tbase, tid) };
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }
    // lookup_fp + cap_notification_cap_get_capNtfnCanSend.
    let cap = match crate::cspace::fast_lookup_cap_t(cur, cptr) { Some(c) => c, None => return false };
    if cap.cap_type() != crate::cap::captype::NOTIFICATION { return false; }
    if !cap.can_send() { return false; }
    let ntfn_id = cap.notification_ptr();
    if ntfn_id == 0 { return false; }
    // seL4 isCurDomainExpired: default single-entry domain schedule never expires.
    if crate::sched::domain_expired() { return false; }
    let badge = cap.badge();

    // seL4 runs the fastpath under the big kernel lock; easyos uses the per-core
    // scheduler lock for the task/run-queue state and NOTIFY_LOCK for the
    // notification object (same order as `notify_signal`).
    let _nl = crate::object::NOTIFY_LOCK.lock();
    // Snapshot the notification (held under NOTIFY_LOCK).
    let (state, bound, head) = match crate::object::fastpath_ntfn_snapshot(ntfn_id) {
        Some(v) => v,
        None => return false,
    };
    match state {
        crate::object::NTFN_ACTIVE => {
            crate::object::fastpath_ntfn_or_active(ntfn_id, badge);
            return true;
        }
        crate::object::NTFN_IDLE => {
            if bound < 0 {
                crate::object::fastpath_ntfn_set_active(ntfn_id, badge);
                return true;
            }
            // A bound TCB that is not blocked on a receive: seL4 marks the
            // notification active without waking it. easyos keeps that path
            // in the slow path (notification_wake_bound handles a TCB blocked
            // on its own bound notification too).
            let dest = bound as usize;
            if !valid_tid(dest) { return false; }
            let dt = unsafe { task_at(tbase, dest) };
            if !(dt.state == ST_BLOCKED && dt.blk_kind == BLK_RECV) { return false; }
            // Wake the bound TCB blocked on receive (seL4 sendSignal Idle +
            // cancelIPC_fp). Same checks as the slow notification_wake_bound.
            if dt.fault.ty != FAULT_NULL { return false; }
            if dt.domain != cur.domain { return false; }
            if dt.pref_cpu as usize != core { return false; }
            if dt.pending_reply_obj != 0 { return false; } // slow path unlinks it
            if dt.queued_recv_ep == 0 { return false; }
            if dt.bound_ntfn != ntfn_id { return false; }
            let sc_id = dt.sc_obj;
            if sc_id == 0 || dt.sc_ptr.is_null() || !crate::object::sc_live(sc_id) { return false; }
            if crate::object::sc_core(sc_id) as usize != core { return false; }
            if !crate::object::sc_thread_pickable(sc_id, crate::clock::now()) { return false; }
            if dt.prio > cur.prio { return false; }
            // ---- point of no return ----
            let _sl = crate::sync::sched_lock_nosave();
            let rt = unsafe { task_mut_at(tbase, dest) };
            crate::sched::dequeue_from_eps(dest);
            rt.blk_kind = BLK_NONE;
            rt.blk_obj = 0;
            rt.last_badge = badge;
            regs::set(&mut rt.regs, regs::BADGE_REG, badge);
            rt.state = ST_RUNNABLE;
            let sp = rt.sc_period();
            let sc_cur = cur.sc_obj;
            if sp != 0 && sc_id != sc_cur {
                crate::object::sc_refill_unblock(sc_id, crate::clock::now());
            }
            // seL4: cur->tcbPriority > dest->tcbPriority -> SCHED_ENQUEUE
            // (prepend), else SCHED_APPEND (tail).
            if cur.prio > dt.prio {
                crate::sched::rq_push_locked(core, dest);
            } else {
                crate::sched::rq_append_locked(core, dest);
            }
            return true;
        }
        crate::object::NTFN_WAITING => {
            let dest = head;
            if !valid_tid(dest) || dest == tid { return false; }
            let dt = unsafe { task_at(tbase, dest) };
            if !(dt.state == ST_BLOCKED && dt.blk_kind == BLK_NOTIFY && dt.blk_obj == ntfn_id) { return false; }
            if dt.fault.ty != FAULT_NULL { return false; }
            if dt.domain != cur.domain { return false; }
            if dt.pref_cpu as usize != core { return false; }
            // SC: bound SC, or one donated from the notification (slow path).
            let sc_id = dt.sc_obj;
            if sc_id == 0 || dt.sc_ptr.is_null() || !crate::object::sc_live(sc_id) {
                return false;
            }
            if crate::object::sc_core(sc_id) as usize != core { return false; }
            if !crate::object::sc_thread_pickable(sc_id, crate::clock::now()) { return false; }
            if dt.prio > cur.prio { return false; }
            // ---- point of no return ----
            let _sl = crate::sync::sched_lock_nosave();
            let empty = crate::object::fastpath_ntfn_pop_head(ntfn_id, dest);
            let rt = unsafe { task_mut_at(tbase, dest) };
            rt.blk_kind = BLK_NONE;
            rt.blk_obj = 0;
            rt.last_badge = badge;
            regs::set(&mut rt.regs, regs::BADGE_REG, badge);
            rt.state = ST_RUNNABLE;
            let sp = rt.sc_period();
            let sc_cur = cur.sc_obj;
            if sp != 0 && sc_id != sc_cur {
                crate::object::sc_refill_unblock(sc_id, crate::clock::now());
            }
            if cur.prio > dt.prio {
                crate::sched::rq_push_locked(core, dest);
            } else {
                crate::sched::rq_append_locked(core, dest);
            }
            if empty {
                crate::object::fastpath_ntfn_set_idle(ntfn_id);
            }
            return true;
        }
        _ => false,
    }
}


// ===========================================================================
// P0-2: fastpath extensions (easyos extension, gated by extension::ENABLED)
// ===========================================================================
//
// seL4's fastpath covers Call, ReplyRecv and (CONFIG_SIGNAL_FASTPATH) Send to
// a Notification. The three below handle the equally common same-core cases
// without the generic invocation decoder:
//
//   * `fastpath_send`  — `SysSend` to an Endpoint whose head receiver is
//     blocked and immediately runnable: transfer the MRs (<= 4, no extra
//     caps) and make the receiver runnable. A non-call send never switches.
//   * `fastpath_recv`  — `SysRecv`/`SysWait` on an Endpoint whose head sender
//     is blocked in a plain send: transfer the sender's MRs into the receiver
//     and wake the sender. The current thread stays running.
//   * `fastpath_yield` — `SysYield` when the current thread is round-robin
//     (or has no bound SC) and no higher-priority thread is queued: charge the
//     budget inline and keep running (no schedule() round trip).
//
// Each handler validates every precondition before modifying any state and
// returns false ("take the slow path") otherwise, so semantics are unchanged.

/// True when the extension fastpaths are available.
#[inline(always)]
fn fp_ext_on() -> bool { crate::extension::ENABLED }

/// seL4 `fastpath_signal`-style state for a bound-notification-active check.
#[inline(always)]
fn ntfn_pending(t: &Task) -> bool {
    t.bound_ntfn != 0 && crate::object::notification_state(t.bound_ntfn) == crate::object::NTFN_ACTIVE
}

/// P0-2: `SysSend` on an Endpoint with a blocked receiver.
/// The receiver becomes runnable (enqueued on this core); the sender stays
/// runnable and keeps running unless the receiver has a higher priority, in
/// which case the slow path is taken (the generic scheduler decides).
#[inline(always)]
pub(crate) fn fastpath_send(tid: usize, cptr: u64, info: u64) -> bool {
    if !fp_ext_on() { return false; }
    if !mi_ok(info) { return false; }
    let tbase = tasks_base();
    let cur = unsafe { task_at(tbase, tid) };
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }
    let cap = match crate::cspace::fast_lookup_cap_t(cur, cptr) { Some(c) => c, None => return false };
    if cap.cap_type() != crate::cap::captype::ENDPOINT { return false; }
    if !cap.can_send() { return false; }
    // A Call (grant right) needs the reply-object path: leave it to fastpath_call.
    if cap.can_grant() { return false; }
    let ep_id = cap.endpoint_ptr();
    if ep_id == 0 { return false; }
    let _l = crate::sync::sched_lock_nosave();
    let e = ep(ep_id);
    let dest = match e.receivers.peek() { Some(d) => d, None => return false };
    if !valid_tid(dest) || dest == tid { return false; }
    let dt = unsafe { task_at(tbase, dest) };
    if dt.state != ST_BLOCKED || dt.blk_kind != BLK_RECV { return false; }
    if dt.fault.ty != FAULT_NULL { return false; }
    if dt.pref_cpu as usize != core { return false; }
    if dt.domain != cur.domain { return false; }
    if ntfn_pending(dt) { return false; }
    // A waiting receiver must already have a schedulable SC: a plain Send has
    // no donation (that is the Call path, which fastpath_call handles); with
    // dt.sc_obj == 0 the slow path donates the sender's SC instead.
    let sc_id = dt.sc_obj;
    if sc_id == 0 || dt.sc_ptr.is_null() || !crate::object::sc_live(sc_id) { return false; }
    if crate::object::sc_core(sc_id) as usize != core { return false; }
    if !crate::object::sc_thread_pickable(sc_id, crate::clock::now()) { return false; }
    // The slow path enqueues the receiver at the head and requests a
    // reschedule, so the sender keeps running only when it is the highest
    // priority runnable thread and strictly outranks the receiver.
    if dt.prio >= cur.prio { return false; }
    // A pending yield-to changes who the scheduler may pick next: decline it.
    if crate::sched::YIELD_TO_PENDING.load(Ordering::Relaxed) != 0 { return false; }
    let dom = unsafe {
        let d = *super::SCHED_DOMAIN[core].get();
        if d < 0 { 0usize } else { (d as usize).min(MAX_DOMAINS - 1) }
    };
    if !super::rq_is_highest_prio(core, dom, cur.prio) { return false; }

    // ---- point of no return ----
    e.receivers.pop_head_fast(dest);
    let badge = cap.badge();
    let len = mi_length(mi_from_word(info)) as usize;
    {
        let rt = unsafe { task_mut_at(tbase, dest) };
        for i in 0..len { regs::set_mr(&mut rt.regs, i, regs::get_mr(&cur.regs, i)); }
        regs::set(&mut rt.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(info)), 0, 0, len as u64));
        regs::set(&mut rt.regs, regs::BADGE_REG, badge);
        rt.last_badge = badge;
        // A plain Send never links a reply object: the receiver's pending
        // reply (passed to its blocking Recv) is discarded, as in send_ipc.
        rt.pending_reply_obj = 0;
        rt.blk_kind = BLK_NONE;
        rt.blk_obj = 0;
        rt.queued_recv_ep = 0;
        rt.state = ST_RUNNABLE;
    }
    if dt.sc_period() != 0 { crate::object::sc_refill_unblock(sc_id, crate::clock::now()); }
    crate::sched::rq_push_locked(core, dest);
    // The sender stays current (strictly higher priority than dest).
    true
}

/// P0-2: `SysRecv`/`SysWait` on an Endpoint whose head sender is a blocked
/// plain `SysSend`. Mirrors the receiver side of seL4 `receiveIPC` EPState_Send:
/// transfer the sender's MRs, record the badge and wake the sender.
/// A queued `Call` sender (blk_is_call) carries a reply object; such sends
/// need the reply path, so the fastpath declines them.
#[inline(always)]
pub(crate) fn fastpath_recv(tid: usize, cptr: u64, is_blocking: bool, reply_cptr: u64) -> bool {
    if !fp_ext_on() { return false; }
    // Blocking receives only: a non-blocking receive's failed-transfer
    // semantics stay on the slow path.
    if !is_blocking { return false; }
    let tbase = tasks_base();
    let cur = unsafe { task_at(tbase, tid) };
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }
    let cap = match crate::cspace::fast_lookup_cap_t(cur, cptr) { Some(c) => c, None => return false };
    if cap.cap_type() != crate::cap::captype::ENDPOINT || !cap.can_receive() { return false; }
    let ep_id = cap.endpoint_ptr();
    if ep_id == 0 { return false; }
    // SysRecv (can_reply) also needs the Reply cap to resolve; only the plain
    // SysWait path (can_reply = false) is handled here.
    let _ = reply_cptr;
    if ntfn_pending(cur) { return false; }

    let _l = crate::sync::sched_lock_nosave();
    let e = ep(ep_id);
    let sender = match e.senders.peek() { Some(s) => s, None => return false };
    if !valid_tid(sender) || sender == tid { return false; }
    let st = unsafe { task_at(tbase, sender) };
    if st.state != ST_BLOCKED || st.blk_kind != BLK_SEND { return false; }
    if st.blk_is_call { return false; }
    if st.fault.ty != FAULT_NULL { return false; }
    if st.pref_cpu as usize != core { return false; }
    if st.domain != cur.domain { return false; }
    // The reply object the receiver passed to Recv must be executable as a
    // plain receive: seL4 receiveIPC with a non-zero reply object expects an
    // unowned/own reply; keep the reply bookkeeping on the slow path.
    if cur.pending_reply_obj != 0 { return false; }
    // The sender must have a schedulable SC (no donation happens here).
    let sc_id = st.sc_obj;
    if sc_id == 0 || st.sc_ptr.is_null() || !crate::object::sc_live(sc_id) { return false; }
    if crate::object::sc_core(sc_id) as usize != core { return false; }
    if !crate::object::sc_thread_pickable(sc_id, crate::clock::now()) { return false; }
    let mi = regs::get(&st.regs, regs::MSGINFO_REG);
    if !mi_ok(mi) { return false; }
    // The fastpath keeps the receiver running; require it to strictly outrank
    // the woken sender and be the highest priority runnable thread.
    if st.prio >= cur.prio { return false; }
    // A pending yield-to changes who the scheduler may pick next: decline it.
    if crate::sched::YIELD_TO_PENDING.load(Ordering::Relaxed) != 0 { return false; }
    let dom = unsafe {
        let d = *super::SCHED_DOMAIN[core].get();
        if d < 0 { 0usize } else { (d as usize).min(MAX_DOMAINS - 1) }
    };
    if !super::rq_is_highest_prio(core, dom, cur.prio) { return false; }

    // ---- point of no return ----
    e.senders.pop();
    let badge = st.blk_badge;
    let len = mi_length(mi_from_word(mi)) as usize;
    {
        let rt = unsafe { task_mut_at(tbase, tid) };
        for i in 0..len { regs::set_mr(&mut rt.regs, i, regs::get_mr(&st.regs, i)); }
        regs::set(&mut rt.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(mi)), 0, 0, len as u64));
        regs::set(&mut rt.regs, regs::BADGE_REG, badge);
        rt.last_badge = badge;
    }
    {
        let s = unsafe { task_mut_at(tbase, sender) };
        s.blk_kind = BLK_NONE;
        s.blk_obj = 0;
        s.queued_send_ep = 0;
        s.state = ST_RUNNABLE;
    }
    if st.sc_period() != 0 {
        crate::object::sc_refill_unblock(sc_id, crate::clock::now());
    }
    crate::sched::rq_push_locked(core, sender);
    true
}

/// P0-2: `SysYield` fastpath. When the current thread has no configured
/// scheduling context (sc_obj == 0, or an SC without a refill list) and there
/// is no other runnable thread in the active domain on this core, seL4
/// `handleYield` -> `yieldBudget` + `schedule()` would re-pick this same
/// thread: the whole schedule() round trip is skipped.
#[inline(always)]
pub(crate) fn fastpath_yield(tid: usize, core: usize) -> bool {
    if !fp_ext_on() { return false; }
    if !valid_tid(tid) { return false; }
    let cur = task_fast(tid);
    if cur.fault.ty != FAULT_NULL { return false; }
    if cur.pref_cpu as usize != core { return false; }
    if cur.state != ST_RUNNABLE && cur.state != ST_RESTART { return false; }
    // A configured SC must go through yield_budget: an exhausted sporadic SC
    // may be postponed, and a round-robin SC must have its budget charged.
    if cur.sc_obj != 0 { return false; }
    if crate::sched::YIELD_TO_PENDING.load(Ordering::Relaxed) != 0 { return false; }
    // No other runnable thread in the active domain on this core (the bitmap
    // does not include the currently-running thread).
    if super::rq_has_runnable_locked(core) { return false; }
    // The thread stays current; nothing to charge (no SC).
    true
}

