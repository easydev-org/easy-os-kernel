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
#[inline]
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
#[inline]
pub(crate) fn fastpath_reply_recv(tid: usize, cptr: u64, info: u64, reply_cptr: u64) -> bool {
    if !mi_ok(info) { return false; }
    let tbase = tasks_base();
    let cur = unsafe { task_at(tbase, tid) };
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }

    // Endpoint cap (receive right) and Reply cap.
    let ep_cap = match crate::cspace::fast_lookup_cap_t(cur, cptr) { Some(c) => c, None => return false };
    if ep_cap.cap_type() != crate::cap::captype::ENDPOINT || !ep_cap.can_receive() { return false; }
    let ep_id = ep_cap.endpoint_ptr();
    if ep_id == 0 { return false; }
    let reply_cap = match crate::cspace::fast_lookup_cap_t(cur, reply_cptr) { Some(c) => c, None => return false };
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
    let (caller_i, rsc) = match crate::object::reply_obj_fp_head(reply_obj) {
        Some(v) => v,
        None => return false,
    };
    let caller = caller_i as usize;
    if caller == 0 || caller >= TASKS_LEN.load(Ordering::Relaxed) { return false; }
    if caller == tid { return false; }
    let ct = unsafe { task_at(tbase, caller) };
    if ct.pending_reply_obj != reply_obj || ct.state != ST_BLOCKED || ct.blk_kind != BLK_REPLY {
        return false;
    }
    if ct.fault.ty != FAULT_NULL { return false; }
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
        let ct = unsafe { task_mut_at(tbase, caller) };
        ct.pending_reply_obj = ct.saved_reply_obj;
        ct.saved_reply_obj = 0;
        for i in 0..len { regs::set_mr(&mut ct.regs, i, regs::get_mr(&cur.regs, i)); }
        regs::set(&mut ct.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(info)), 0, 0, len as u64));
        regs::set(&mut ct.regs, regs::BADGE_REG, 0);
        ct.last_badge = 0;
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
/// Notification cap in the common non-blocking cases. Mirrors the notification
/// state transitions of seL4 `sendSignal` (src/object/notification.c):
///   * Active: OR the badge into the pending identifier, return to the
///     current thread (`restore_user_context`, no scheduling change);
///   * Idle without a bound TCB: publish the badge as active.
/// All cases that would wake a thread (Idle with a bound TCB, Waiting) and all
/// precondition failures fall back to the slow path unchanged.
#[inline]
pub(crate) fn fastpath_signal(tid: usize, cptr: u64) -> bool {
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
    // seL4 isCurDomainExpired.
    if crate::sched::domain_expired() { return false; }
    let badge = cap.badge();
    let _nl = crate::object::NOTIFY_LOCK.lock();
    let (state, bound) = match crate::object::fastpath_ntfn_snapshot(ntfn_id) {
        Some(v) => v,
        None => return false,
    };
    match state {
        crate::object::NTFN_ACTIVE => {
            crate::object::fastpath_ntfn_or_active(ntfn_id, badge);
            true
        }
        crate::object::NTFN_IDLE if bound < 0 => {
            crate::object::fastpath_ntfn_set_active(ntfn_id, badge);
            true
        }
        _ => false,
    }
}
