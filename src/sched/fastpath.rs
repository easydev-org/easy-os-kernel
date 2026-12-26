//! seL4 fastpath: `fastpath_call` and `fastpath_reply_recv`.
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
pub(crate) fn fastpath_call(tid: usize, cptr: u64, info: u64) -> bool {
    if !mi_ok(info) { return false; }
    let cur = task_ref(tid);
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }

    // Fast capability lookup (root CNode, radix 12).
    let ep_cap = match crate::cspace::fast_lookup_cap(tid, cptr) { Some(c) => c, None => return false };
    if ep_cap.cap_type() != crate::cap::captype::ENDPOINT { return false; }
    if !ep_cap.can_send() || (!ep_cap.can_grant() && !ep_cap.can_grant_reply()) { return false; }
    let ep_id = ep_cap.endpoint_ptr();
    if ep_id == 0 { return false; }

    let _l = crate::sync::sched_lock();
    let e = ep(ep_id);
    let dest = match e.receivers.peek() { Some(d) => d, None => return false };
    if !valid_tid(dest) { return false; }
    if dest == tid { return false; }
    let dt = task_ref(dest);
    // seL4 MCS: the destination must be blocked on receive and have no
    // pending reply object of its own (its reply object is the one it passed
    // to Recv, which the caller's Call links).
    if dt.state != ST_BLOCKED || dt.blk_kind != BLK_RECV { return false; }
    if dt.fault.ty != FAULT_NULL { return false; }
    if dt.pref_cpu as usize != core { return false; }
    if dt.domain != cur.domain { return false; }
    if dt.bound_ntfn != 0 && crate::object::notification_state(dt.bound_ntfn) == crate::object::NTFN_ACTIVE {
        return false;
    }
    // seL4: a passive receiver (no SC) gets the caller's SC donated, and the
    // reply object must exist; an active receiver keeps its own SC.
    let reply_obj = dt.pending_reply_obj;
    if reply_obj == 0 { return false; }
    if !crate::object::reply_is_live(reply_obj) { return false; }
    if crate::object::reply_obj_info(reply_obj) != Some(dest as i32) { return false; }
    let donate = dt.sc_obj == 0;
    if donate {
        if cur.sc_obj == 0 || !crate::object::sc_live(cur.sc_obj) { return false; }
    }
    // seL4 priority check: if the destination has a lower priority than the
    // current thread it may still be switched to directly only when it is the
    // highest-priority runnable thread on this core.
    if dt.prio < cur.prio && !fastpath_can_pick(core, dest) { return false; }
    // Also ensure no other runnable thread outranks the destination (after
    // the current thread blocks).
    if !fastpath_can_pick(core, dest) { return false; }

    // ---- point of no return ----
    e.receivers.pop();
    clear_queue_slot(dest, false);
    let badge = ep_cap.badge();
    let len = mi_length(mi_from_word(info)) as usize;

    // Message transfer (MRs + msgInfo + badge); <= 4 MRs, no extra caps.
    {
        let st = task_ref(tid);
        let rt = task_mut(dest);
        for i in 0..len { regs::set_mr(&mut rt.regs, i, regs::get_mr(&st.regs, i)); }
        regs::set(&mut rt.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(info)), 0, 0, len as u64));
        regs::set(&mut rt.regs, regs::BADGE_REG, badge);
        rt.last_badge = badge;
        rt.pending_reply_obj = 0;
        rt.blk_kind = BLK_NONE;
        rt.blk_obj = 0;
        rt.state = ST_RUNNABLE;
    }

    // Link the reply object to the caller (seL4 reply_link_caller).
    {
        crate::object::reply_obj_set(reply_obj, tid as i32);
        crate::object::reply_obj_set_grant(reply_obj, ep_cap.can_grant());
        let ct = task_mut(tid);
        let prev_r = ct.pending_reply_obj;
        if prev_r != 0 { crate::object::reply_chain_push(prev_r, reply_obj); }
        ct.saved_reply_obj = prev_r;
        ct.pending_reply_obj = reply_obj;
        ct.state = ST_BLOCKED;
        ct.blk_kind = BLK_REPLY;
        ct.blk_obj = 0;
    }
    if donate { let _ = donate_sc_locked(tid, dest); }

    // seL4 sendIPC: refill_unblock_check for a sporadic SC becoming active.
    let dest_sc = task_ref(dest).sc_obj;
    if dest_sc != 0 && crate::object::sc_live(dest_sc) {
        let cur_sc = task_ref(tid).sc_obj;
        if dest_sc != cur_sc { crate::object::sc_refill_unblock(dest_sc, crate::clock::now()); }
    }

    fastpath_switch_to(core, tid, dest);
    true
}

/// seL4 `fastpath_reply_recv`: current thread `tid` replies via the reply
/// object in `reply_cptr` and then receives on endpoint `cptr` (ReplyRecv).
/// Returns true if handled; false means "take the slow path" untouched.
pub(crate) fn fastpath_reply_recv(tid: usize, cptr: u64, info: u64, reply_cptr: u64) -> bool {
    if !mi_ok(info) { return false; }
    let cur = task_ref(tid);
    if cur.fault.ty != FAULT_NULL { return false; }
    let core = crate::smp::this_cpu() & (MAX_CORES - 1);
    if cur.pref_cpu as usize != core { return false; }

    // Endpoint cap (receive right) and Reply cap.
    let ep_cap = match crate::cspace::fast_lookup_cap(tid, cptr) { Some(c) => c, None => return false };
    if ep_cap.cap_type() != crate::cap::captype::ENDPOINT || !ep_cap.can_receive() { return false; }
    let ep_id = ep_cap.endpoint_ptr();
    if ep_id == 0 { return false; }
    let reply_cap = match crate::cspace::fast_lookup_cap(tid, reply_cptr) { Some(c) => c, None => return false };
    if reply_cap.cap_type() != crate::cap::captype::REPLY { return false; }
    let reply_obj = reply_cap.reply_ptr();
    if reply_obj == 0 || !crate::object::reply_is_live(reply_obj) { return false; }

    // Bound notification pending: seL4 takes the slow path.
    if cur.bound_ntfn != 0 && crate::object::notification_state(cur.bound_ntfn) == crate::object::NTFN_ACTIVE {
        return false;
    }

    let _l = crate::sync::sched_lock();
    let e = ep(ep_id);
    if !e.senders.is_empty() { return false; }

    // Reply must be linked to the caller, and the caller blocked on reply.
    let caller = match crate::object::reply_obj_info(reply_obj) {
        Some(c) if c > 0 && (c as usize) < task_count() => c as usize,
        _ => return false,
    };
    if caller == tid { return false; }
    let ct = task_ref(caller);
    if ct.pending_reply_obj != reply_obj || ct.state != ST_BLOCKED || ct.blk_kind != BLK_REPLY {
        return false;
    }
    if ct.fault.ty != FAULT_NULL { return false; }
    if ct.pref_cpu as usize != core { return false; }
    if ct.domain != cur.domain { return false; }
    // seL4 MCS fastpath_reply_recv: reply must be at the head of the call
    // chain (replySC == current SC); in our model the reply chain head has no
    // previous reply and the caller has no saved outer reply.
    if ct.saved_reply_obj != 0 { return false; }
    if crate::object::reply_chain_prev(reply_obj) != 0 { return false; }
    // The reply phase needs the caller to become the highest-priority
    // runnable thread on this core so we can switch to it directly.
    if !fastpath_can_pick(core, caller) { return false; }

    // ---- point of no return ----
    let len = mi_length(mi_from_word(info)) as usize;
    // Reply transfer: copy the server's MRs to the caller, unlink reply.
    {
        let st = task_ref(tid);
        let ct = task_mut(caller);
        for i in 0..len { regs::set_mr(&mut ct.regs, i, regs::get_mr(&st.regs, i)); }
        regs::set(&mut ct.regs, regs::MSGINFO_REG, mi_new(mi_label(mi_from_word(info)), 0, 0, len as u64));
        regs::set(&mut ct.regs, regs::BADGE_REG, 0);
        ct.last_badge = 0;
        ct.faulting = false;
        ct.pending_reply_obj = ct.saved_reply_obj;
        ct.saved_reply_obj = 0;
        ct.blk_kind = BLK_NONE;
        ct.blk_obj = 0;
        ct.state = ST_RUNNABLE;
    }
    crate::object::reply_obj_set(reply_obj, -1);
    let _ = crate::object::reply_chain_pop(reply_obj);
    // Return a donated SC to the caller before the server blocks again.
    let _ = return_donated_sc_locked(tid);
    let caller_sc = task_ref(caller).sc_obj;
    if caller_sc != 0 && crate::object::sc_live(caller_sc) {
        crate::object::sc_refill_unblock(caller_sc, crate::clock::now());
    }

    // Receive phase: block the server on the endpoint, linking the reply
    // object to it (seL4 sets replyTCB = current thread while BlockedOnReceive).
    {
        let st = task_mut(tid);
        st.state = ST_BLOCKED;
        st.blk_kind = BLK_RECV;
        st.blk_obj = ep_id;
        st.pending_reply_obj = reply_obj;
    }
    crate::object::reply_obj_set(reply_obj, tid as i32);
    e.receivers.push(tid);
    task_mut(tid).queued_recv_ep = ep_id;

    fastpath_switch_to(core, tid, caller);
    true
}
