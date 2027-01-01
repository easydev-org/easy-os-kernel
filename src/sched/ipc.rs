//! Endpoint IPC and Notification signalling (seL4 semantics).
//!
//! Mirrors `src/object/endpoint.c`, `src/object/notification.c` and
//! `src/kernel/thread.c` (`doIPCTransfer`, `transferCaps`, `doReplyTransfer`).
#![allow(dead_code)]

#![allow(unused_imports)]
use super::*;
use crate::abi::*;
use crate::cspace;
use crate::error;
use crate::ipc_buf;
use crate::regs;

pub(crate) fn reset_eps() {}

#[inline(always)]
pub(crate) fn clear_queue_slot_pub(tid: usize, sender: bool) { clear_queue_slot(tid, sender) }
#[inline(always)]
pub(crate) fn clear_queue_slot(tid: usize, sender: bool) {
    if !valid_tid(tid) { return; }
    if sender { task_mut(tid).queued_send_ep = 0; }
    else { task_mut(tid).queued_recv_ep = 0; }
}

static DUMMY_EP: crate::sync::SyncCell<Endpoint> =
    crate::sync::SyncCell::new(Endpoint { senders: WaitQ::new(), receivers: WaitQ::new() });

pub(crate) fn ep_obj_index(idx: u64) -> Option<usize> { crate::object::endpoint_index(idx) }
pub(crate) fn epq_at(i: usize) -> Option<&'static mut Endpoint> { crate::object::endpoint_queue_by_index(i) }
#[inline(always)]
pub(crate) fn ep(idx: u64) -> &'static mut Endpoint {
    if idx == 0 { return unsafe { &mut *DUMMY_EP.get() }; }
    crate::object::ep_queue_at(idx)
}

pub fn abort_endpoint_waiters(q: &mut Endpoint) {
    let _l = crate::sync::sched_lock();
    while let Some(tid) = q.senders.pop() {
        clear_queue_slot(tid, true);
        if tid < task_count() {
            let t = task_mut(tid);
            if t.state == ST_BLOCKED {
                t.blk_kind = BLK_NONE;
                t.state = ST_RESTART;
                rq_enqueue_locked(tid);
            }
        }
    }
    while let Some(tid) = q.receivers.pop() {
        clear_queue_slot(tid, false);
        if tid < task_count() {
            let t = task_mut(tid);
            if t.state == ST_BLOCKED {
                if t.pending_reply_obj != 0 {
                    let ro = t.pending_reply_obj;
                    crate::object::reply_obj_set(ro, -1);
                    t.pending_reply_obj = 0;
                }
                t.blk_kind = BLK_NONE;
                t.state = ST_RESTART;
                rq_enqueue_locked(tid);
            }
        }
    }
}

pub(crate) fn dequeue_from_eps(tid: usize) {
    if !valid_tid(tid) { return; }
    let t = task_mut(tid);
    let se = t.queued_send_ep;
    if se != 0 {
        ep(se).senders.remove(tid);
        t.queued_send_ep = 0;
    }
    let re = t.queued_recv_ep;
    if re != 0 {
        ep(re).receivers.remove(tid);
        t.queued_recv_ep = 0;
    }
}

pub(crate) fn cancel_ipc_locked(tid: usize) {
    if !valid_tid(tid) { return; }
    let t = task_mut(tid);
    t.fault = crate::object::FaultInfo::null();
    match t.blk_kind {
        BLK_SEND | BLK_RECV => {
            dequeue_from_eps(tid);
            // seL4 cancelIPC (BlockedOnReceive): reply_unlink the receive reply
            // object and set the thread Inactive.
            if t.blk_kind == BLK_RECV && t.pending_reply_obj != 0 {
                let robj = t.pending_reply_obj;
                crate::object::reply_obj_set(robj, -1);
                t.pending_reply_obj = 0;
            }
            t.blk_kind = BLK_NONE;
            t.state = ST_INACTIVE;
        }
        BLK_NOTIFY => {
            let obj = t.blk_obj;
            if obj != 0 { crate::object::notification_remove_waiter(obj, tid); }
            t.blk_kind = BLK_NONE;
            t.state = ST_INACTIVE;
        }
        BLK_REPLY => {
            let robj = t.pending_reply_obj;
            if robj != 0 {
                // seL4 reply_remove_tcb: break the reply chain / pop from the
                // SC call stack, then reply_unlink. The SC (if donated to the
                // callee) is not taken back from the callee here.
                if crate::object::reply_obj_sc(robj) != 0 {
                    let _ = crate::object::reply_obj_pop_sc(robj);
                } else {
                    crate::object::reply_chain_break(robj);
                }
                crate::object::reply_obj_set(robj, -1);
                t.pending_reply_obj = 0;
            }
            t.blk_kind = BLK_NONE;
            t.state = ST_INACTIVE;
        }
        _ => {}
    }
}

/// Notification signalling of a bound TCB (seL4 `sendSignal` idle case).
/// seL4 `maybeDonateSchedContext`: if the thread has no SC and the
/// notification has a bound, unbound SC, donate it (bind it to the thread),
/// then `schedContext_resume` + `refill_unblock_check` when the donated SC is
/// sporadic and becoming active (seL4 `receiveSignal` active case).
fn maybe_donate_ntfn_sc(tid: usize, ntfn_id: u64) {
    if task_ref(tid).sc_obj != 0 { return; }
    let sc_id = crate::object::notification_sc_unlocked(ntfn_id);
    if sc_id == 0 { return; }
    if crate::object::sc_bound_task(sc_id) >= 0 { return; }
    if let Some((b, p)) = crate::object::sc_config(sc_id) {
        if crate::object::sc_bind(sc_id, tid) {
            // NB: called with SCHED held (notification_wake_bound) or
            // NOTIFY_LOCK held (notify_signal): update the task mirror
            // directly without re-locking.
            let _ = (b, p);
            task_mut(tid).set_sc(sc_id);
            if crate::object::sc_sporadic_period(sc_id) != 0 {
                crate::object::sc_refill_unblock(sc_id, crate::clock::now());
            }
        }
    }
}

pub(crate) fn notification_wake_bound(tid: usize, ntfn_id: u64, badge: u64) -> bool {
    let _l = crate::sync::SCHED.lock();
    if !valid_tid(tid) { return false; }
    let (state, kind, obj) = {
        let t = task_ref(tid);
        (t.state, t.blk_kind, t.blk_obj)
    };
    // seL4 sendSignal: a bound TCB blocked on ANY endpoint receive (including a
    // receive on its bound notification, which is also BlockedOnReceive in
    // seL4) is cancelled and woken with the badge.
    let blocked_recv = state == ST_BLOCKED && kind == BLK_RECV;
    let blocked_notify = state == ST_BLOCKED && kind == BLK_NOTIFY && obj == ntfn_id;
    if !blocked_recv && !blocked_notify { return false; }
    if blocked_recv {
        dequeue_from_eps(tid);
        // seL4 sendSignal (Idle + bound TCB BlockedOnReceive) -> cancelIPC(tcb):
        // the receive's Reply object is unlinked (MCS reply_tcb) before the
        // thread is woken with the notification badge. Without this the reply
        // object stays linked to a runnable thread and the next receiveIPC
        // would cancel the thread (cancelIPC) or double-link the reply.
        let robj = task_ref(tid).pending_reply_obj;
        if robj != 0 {
            crate::object::reply_obj_set(robj, -1);
            task_mut(tid).pending_reply_obj = 0;
        }
    }
    // NB: for a blocked notification waiter the caller (notify_signal) holds
    // NOTIFY_LOCK; do not re-lock it here. The waiter's own schedule() return
    // path clears blk_kind after wake, so leaving the queue entry is safe.
    maybe_donate_ntfn_sc(tid, ntfn_id);
    let t = task_mut(tid);
    t.blk_kind = BLK_NONE;
    t.last_badge = badge;
    regs::set(&mut t.regs, regs::BADGE_REG, badge);
    t.state = ST_RUNNABLE;
    crate::sched::sc_unblock_check(tid);
    rq_enqueue_locked(tid);
    request_resched();
    true
}

pub(crate) fn notification_deliver_wake(tid: usize, ntfn_id: u64, badge: u64) {
    let _l = crate::sync::SCHED.lock();
    if !valid_tid(tid) { return; }
    maybe_donate_ntfn_sc(tid, ntfn_id);
    let t = task_mut(tid);
    t.last_badge = badge;
    t.blk_kind = BLK_NONE;
    regs::set(&mut t.regs, regs::BADGE_REG, badge);
    if t.state == ST_BLOCKED || t.state == ST_RUNNABLE {
        t.state = ST_RUNNABLE;
        crate::sched::sc_unblock_check(tid);
        rq_enqueue_locked(tid);
        request_resched();
    }
}

/// Notification object destroyed: wake all waiters.
pub(crate) fn abort_notification_waiters(ntfn_id: u64) {
    let _l = crate::sync::SCHED.lock();
    for i in 1..task_count() {
        let t = task_mut(i);
        if t.state == ST_BLOCKED && t.blk_kind == BLK_NOTIFY && t.blk_obj == ntfn_id {
            t.blk_kind = BLK_NONE;
            t.state = ST_RESTART;
            rq_enqueue_locked(i);
        }
    }
}

pub(crate) fn abort_notification_waiter(tid: usize) {
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_BLOCKED && t.blk_kind == BLK_NOTIFY {
        t.blk_kind = BLK_NONE;
        t.state = ST_RESTART;
        rq_enqueue_locked(tid);
    }
}

/// A Reply object was destroyed: cancel its target caller's blocked call.
pub(crate) fn cancel_reply_target(tid: usize, reply_obj: u64) {
    let _l = crate::sync::SCHED.lock();
    if !valid_tid(tid) { return; }
    let t = task_mut(tid);
    if t.pending_reply_obj == reply_obj {
        t.pending_reply_obj = 0;
        // seL4 finaliseCap(reply) -> cancelIPC(tcb) for both BlockedOnReply
        // and BlockedOnReceive (reply_unlink + Inactive).
        if t.state == ST_BLOCKED && (t.blk_kind == BLK_REPLY || t.blk_kind == BLK_RECV) {
            if t.blk_kind == BLK_RECV { dequeue_from_eps(tid); }
            t.blk_kind = BLK_NONE;
            t.state = ST_INACTIVE;
        }
    }
}

/// Read the sender's message from registers + IPC buffer.
pub(crate) fn load_msg(tid: usize, mi: u64) -> Msg {
    let t = task_mut(tid);
    let len = (mi_length(mi) as usize).min(MSG_WORDS);
    let mut m = Msg::empty();
    m.label = mi_label(mi);
    m.len = len;
    let mut got = 0usize;
    for i in 0..len {
        if i < MR_COUNT {
            m.words[i] = regs::get_mr(&t.regs, i);
        } else if ipc_buf::has(t) {
            m.words[i] = ipc_buf::read(t, IPC_W_MSG + i);
        }
        got = i + 1;
    }
    m.len = got;
    m
}

/// seL4 `lookupExtraCaps`: resolve the extra capability CPtrs from the sender's
/// IPC buffer into a `CapXfer`.
/// On failure returns `(failing_cptr, error)` so the caller can raise a CapFault
/// whose address is the failing extra CPtr (seL4 `lookupExtraCaps`).
pub(crate) fn lookup_extra_caps(tid: usize, mi: u64) -> Result<CapXfer, (u64, u64)> {
    let mut x = CapXfer::empty();
    let n = mi_extra_caps(mi) as usize;
    if n == 0 { return Ok(x); }
    let t = task_ref(tid);
    if !ipc_buf::has(t) { return Ok(x); }
    for i in 0..n.min(MSG_MAX_EXTRA_CAPS) {
        let cptr = ipc_buf::read(t, IPC_W_CAPS + i);
        match cspace::lookup_cap(tid, cptr) {
            Ok((cap, slot)) => {
                // A null capability in a slot is a valid extra-cap entry (seL4
                // passes seL4_CapNull to mean "no capability").
                x.push(cap, slot);
            }
            Err(lf) => {
                error::set_failed_lookup(false, lf);
                return Err((cptr, SE_FAILED_LOOKUP));
            }
        }
    }
    Ok(x)
}

/// Deliver a message from `sender` into `receiver` (seL4 doNormalTransfer).
pub(crate) fn do_ipc_transfer(sender: usize, ep_id: Option<u64>, badge: u64, can_grant: bool, receiver: usize) {
    let st = task_ref(sender);
    let fault = st.fault;
    if fault.ty != FAULT_NULL {
        do_fault_transfer(badge, sender, receiver);
        return;
    }
    let mi = regs::get(&st.regs, regs::MSGINFO_REG);
    let len = (mi_length(mi) as usize).min(MSG_WORDS);
    let extra = if can_grant { lookup_extra_caps(sender, mi).ok() } else { None };

    // Copy MRs into the receiver's registers / IPC buffer. For the common
    // short message (<= 4 MRs, no extra caps) avoid materialising the 120-word
    // Msg buffer.
    if len <= MR_COUNT && extra.is_none() {
        let rt = task_mut(receiver);
        let out_mi = mi_new(mi_label(mi), 0, 0, len as u64);
        for i in 0..len { regs::set_mr(&mut rt.regs, i, regs::get_mr(&st.regs, i)); }
        regs::set(&mut rt.regs, regs::MSGINFO_REG, out_mi);
        regs::set(&mut rt.regs, regs::BADGE_REG, badge);
        rt.last_badge = badge;
        return;
    }
    let msg = load_msg(sender, mi);
    let n = msg.len;

    // Copy MRs into the receiver's registers / IPC buffer.
    {
        let rt = task_mut(receiver);
        for i in 0..n {
            if i < MR_COUNT {
                regs::set_mr(&mut rt.regs, i, msg.words[i]);
            } else if ipc_buf::has(rt) {
                ipc_buf::write(rt, IPC_W_MSG + i, msg.words[i]);
            }
        }
        // MessageInfo: label/capsUnwrapped/extraCaps/length.
        let out_mi;
        let mut extra_caps_count = 0u64;
        let mut unwrapped = 0u64;
        let mut installed_slot: Option<usize> = None;
        if let Some(x) = extra {
            if x.n > 0 && ipc_buf::has(rt) {
                // Resolve the receive slot from the receiver's IPC buffer.
                let rc = ipc_buf::read(rt, IPC_W_RECEIVE_CNODE);
                let ri = ipc_buf::read(rt, IPC_W_RECEIVE_INDEX);
                let rd = ipc_buf::read(rt, IPC_W_RECEIVE_DEPTH);
                let mut dest: Option<cspace::SlotRef> = None;
                if let Ok((root, _)) = cspace::lookup_cap(receiver, rc) {
                    if let Ok(s) = cspace::lookup_target_slot(receiver, root, ri, rd) {
                        if s.is_empty(receiver) { dest = Some(s); }
                    }
                }
                // seL4 transferCaps: count only caps actually transferred
                // (unwrapped badge or installed derived cap); stop on a null /
                // underivable cap (A35).
                for i in 0..x.n {
                    let cap = x.caps[i];
                    if cap.is_null() { break; }
                    if let Some(ep) = ep_id {
                        if let ObjKind::Endpoint(eid) = cap.kind() {
                            if eid == ep {
                                ipc_buf::write(rt, IPC_W_CAPS + i, cap.badge());
                                unwrapped |= 1 << i;
                                // seL4 transferCaps: `i` counts the cap slot
                                // (the endpoint is unwrapped, not installed),
                                // so extraCaps = i+1 as well.
                                extra_caps_count = (i + 1) as u64;
                                continue;
                            }
                        }
                    }
                    if let Some(s) = dest {
                        // seL4 transferCaps -> deriveCap: reject caps whose
                        // derivation is illegal (untyped with children,
                        // unmapped PageTable/VSpace, zombie, IRQControl).
                        let owner = x.slots[i].unwrap_or(cspace::SlotRef { cnode_id: 0, index: 0 });
                        let nc = match cspace::derive_cap_checked(cap, sender, owner) {
                            Some(c) => c,
                            None => break,
                        };
                        // seL4: a null derived cap is not installed and stops
                        // the transfer; do not count it as transferred.
                        if nc.is_null() { break; }
                        // seL4 transferCaps -> cteInsert(dc_ret.cap, slot, destSlot):
                        // the installed capability becomes an MDB child of the
                        // sender's capability slot so the receiver's untyped
                        // freeIndex / revoke / ensureNoChildren semantics work.
                        if s.is_empty(receiver) {
                            cspace::cte_insert_cross(sender, nc, owner, receiver, s);
                            installed_slot = Some(s.index);
                            extra_caps_count = (i + 1) as u64;
                            dest = None;
                            continue;
                        }
                    }
                    break;
                }
                let _ = installed_slot;
            }
        }
        out_mi = mi_new(msg.label, unwrapped, extra_caps_count, n as u64);
        regs::set(&mut rt.regs, regs::MSGINFO_REG, out_mi);
        regs::set(&mut rt.regs, regs::BADGE_REG, badge);
        rt.last_badge = badge;
    }
    let _ = n;
}

pub(crate) fn do_fault_transfer(badge: u64, sender: usize, receiver: usize) {
    let mut words = [0u64; MSG_WORDS];
    let mut n = 0usize;
    let fault = task_ref(sender).fault;
    let lf = task_ref(sender).lookup_fault;
    match fault.ty {
        FAULT_CAP => {
            let st = task_ref(sender);
            let rip = regs::ctx_get(&st.regs, st.tls_base, st.extra_gp, 0);
            words[CAPFAULT_IP] = rip;
            words[CAPFAULT_ADDR] = fault.addr;
            words[CAPFAULT_IN_RECV_PHASE] = if fault.in_receive_phase { 1 } else { 0 };
            words[CAPFAULT_LOOKUP_FAILURE_TYPE] = lf.ty + 1;
            match lf.ty {
                LUF_INVALID_ROOT => n = 4,
                LUF_MISSING_CAPABILITY => { words[CAPFAULT_BITS_LEFT] = lf.bits_left; n = 5; }
                LUF_DEPTH_MISMATCH => {
                    words[CAPFAULT_BITS_LEFT] = lf.bits_left;
                    words[CAPFAULT_DEPTH_MISMATCH_BITS_FOUND] = lf.bits_found;
                    n = 6;
                }
                LUF_GUARD_MISMATCH => {
                    words[CAPFAULT_BITS_LEFT] = lf.bits_left;
                    words[CAPFAULT_GUARD_MISMATCH_GUARD_FOUND] = lf.guard_found;
                    words[CAPFAULT_GUARD_MISMATCH_BITS_FOUND] = lf.bits_found;
                    n = 7;
                }
                _ => n = 4,
            }
        }
        FAULT_VM => {
            let st = task_ref(sender);
            words[VMFAULT_IP] = regs::ctx_get(&st.regs, st.tls_base, st.extra_gp, 0);
            words[VMFAULT_ADDR] = fault.addr;
            words[VMFAULT_PREFETCH_FAULT] = if fault.instruction_fault { 1 } else { 0 };
            words[VMFAULT_FSR] = fault.fsr;
            n = 4;
        }
        FAULT_UNKNOWN_SYSCALL => {
            let st = task_ref(sender);
            for (i, &r) in regs::SYSCALL_MSG_CTX.iter().enumerate() {
                let v = if r < 0 { 0 } else { regs::get(&st.regs, r as usize) };
                words[i] = v;
            }
            words[regs::N_SYSCALL_MSG] = fault.syscall_number;
            n = regs::N_SYSCALL_MSG + 1;
        }
        FAULT_USER_EXCEPTION => {
            let st = task_ref(sender);
            for (i, &r) in regs::EXCEPTION_MSG_CTX.iter().enumerate() {
                let v = if r < 0 { 0 } else { regs::get(&st.regs, r as usize) };
                words[i] = v;
            }
            words[regs::N_EXCEPTION_MSG] = fault.number;
            words[regs::N_EXCEPTION_MSG + 1] = fault.code;
            n = regs::N_EXCEPTION_MSG + 2;
        }
        FAULT_TIMEOUT => {
            words[TIMEOUT_DATA] = fault.badge;
            words[TIMEOUT_CONSUMED] = fault.consumed;
            n = 2;
        }
        // seL4 Arch_setMRs_fault (aarch64): one MR per VCPU fault.
        FAULT_VGIC_MAINTENANCE => {
            words[VGICMAINT_IDX] = if fault.code != 0 { fault.number } else { u64::MAX };
            n = 1;
        }
        FAULT_VCPU_FAULT => {
            words[VCPUFAULT_HSR] = fault.fsr;
            n = 1;
        }
        FAULT_VPPI_EVENT => {
            words[VPPIEVENT_IRQ] = fault.number;
            n = 1;
        }
        _ => {}
    }
    let rt = task_mut(receiver);
    for i in 0..n {
        if i < MR_COUNT { regs::set_mr(&mut rt.regs, i, words[i]); }
        else if ipc_buf::has(rt) { ipc_buf::write(rt, IPC_W_MSG + i, words[i]); }
    }
    let out_mi = mi_new(fault.ty, 0, 0, n as u64);
    regs::set(&mut rt.regs, regs::MSGINFO_REG, out_mi);
    regs::set(&mut rt.regs, regs::BADGE_REG, badge);
    rt.last_badge = badge;
}

/// seL4 `doReplyTransfer` for a Reply object.
pub(crate) fn do_reply_transfer(sender: usize, reply_obj: u64, can_grant: bool) -> Option<usize> {
    let caller = match crate::object::reply_obj_info(reply_obj) {
        Some(v) => v,
        None => return None,
    };
    if caller < 0 { return None; }
    let caller = caller as usize;
    if !valid_tid(caller) { return None; }
    // Same-core reply transfer (the common pinned-pair case): use this core's
    // scheduler lock so independent pairs on other cores do not serialize on
    // the global SCHED lock; cross-core replies keep the global lock.
    let cur_core = crate::smp::this_cpu() & (MAX_CORES - 1);
    let caller_core = task_ref(caller).pref_cpu as usize;
    let _core_g;
    let _global_g;
    if caller_core < MAX_CORES && caller_core == cur_core {
        _core_g = Some(crate::sync::sched_lock());
        _global_g = None;
    } else {
        _core_g = None;
        _global_g = Some(crate::sync::SCHED.lock());
    }
    let ct = task_ref(caller);
    // seL4 doReplyTransfer: the reply's replyTCBPtr must point at this caller
    // and the caller must be blocked on reply with this reply object linked
    // (the TCB's back-pointer, seL4 reply object chain link).
    if ct.pending_reply_obj != reply_obj || ct.state != ST_BLOCKED || ct.blk_kind != BLK_REPLY {
        return None;
    }
    // seL4 reply_remove: if the reply is on an SC stack, pop it (reply_pop);
    // otherwise break the reply chain at it. Then reply_unlink clears replyTCB.
    if crate::object::reply_obj_sc(reply_obj) != 0 {
        let _ = crate::object::reply_obj_pop_sc(reply_obj);
    } else {
        crate::object::reply_chain_break(reply_obj);
    }
    crate::object::reply_obj_set(reply_obj, -1);
    // seL4 doReplyTransfer: a sporadic SC of the woken caller is unblocked
    // before the reply transfer.
    let caller_sc = task_ref(caller).sc_obj;
    if caller_sc != 0 && crate::object::sc_live(caller_sc) {
        crate::object::sc_refill_unblock(caller_sc, crate::clock::now());
    }
    let fault_type = task_ref(caller).fault.ty;
    if fault_type == FAULT_NULL {
        do_ipc_transfer(sender, None, 0, can_grant, caller);
        let ct = task_mut(caller);
        ct.faulting = false;
        ct.pending_reply_obj = ct.saved_reply_obj;
        ct.saved_reply_obj = 0;
        ct.blk_kind = BLK_NONE;
        ct.state = ST_RUNNABLE;
        rq_enqueue_locked(caller);
        let _ = sender;
        let _ = return_donated_sc_locked(sender);
        return Some(caller);
    } else {
        let restart = handle_fault_reply(caller, sender);
        let ct = task_mut(caller);
        ct.faulting = false;
        ct.fault = crate::object::FaultInfo::null();
        ct.pending_reply_obj = ct.saved_reply_obj;
        ct.saved_reply_obj = 0;
        ct.blk_kind = BLK_NONE;
        ct.state = if restart { ST_RUNNABLE } else { ST_INACTIVE };
        if restart { rq_enqueue_locked(caller); }
    }
    let _ = return_donated_sc_locked(sender);
    Some(caller)
}

/// seL4 `handleFaultReply`: copy reply MRs into the faulted thread's context.
pub(crate) fn handle_fault_reply(receiver: usize, sender: usize) -> bool {
    let st = task_ref(sender);
    let tag = regs::get(&st.regs, regs::MSGINFO_REG);
    let label = mi_label(tag);
    let length = mi_length(tag) as usize;
    let fault = task_ref(receiver).fault;
    match fault.ty {
        FAULT_CAP | FAULT_VM | FAULT_VGIC_MAINTENANCE | FAULT_VCPU_FAULT | FAULT_VPPI_EVENT => true,
        FAULT_UNKNOWN_SYSCALL => {
            let n = length.min(regs::N_SYSCALL_MSG);
            copy_fault_reply_mrs(sender, receiver, &regs::SYSCALL_MSG_CTX, n);
            label == 0
        }
        FAULT_USER_EXCEPTION => {
            let n = length.min(regs::N_EXCEPTION_MSG);
            copy_fault_reply_mrs(sender, receiver, &regs::EXCEPTION_MSG_CTX, n);
            label == 0
        }
        FAULT_TIMEOUT => {
            // seL4 api/faults.c: copyMRsFaultReply(MessageID_TimeoutReply,
            // min(length, n_timeoutMessage)) restores the timed-out thread's
            // register context from the timeout handler's reply.
            let n = length.min(regs::N_TIMEOUT_MSG);
            copy_fault_reply_ctx(sender, receiver, n);
            label == 0
        }
        _ => true,
    }
}

fn copy_fault_reply_mrs(sender: usize, receiver: usize, map: &[i32], n: usize) {
    let st = task_ref(sender);
    let mut vals = [0u64; 32];
    let cnt = n.min(32);
    for i in 0..cnt {
        if i < MR_COUNT {
            vals[i] = regs::get_mr(&st.regs, i);
        } else if ipc_buf::has(st) {
            vals[i] = ipc_buf::read(st, IPC_W_MSG + i);
        }
    }
    let rt = task_mut(receiver);
    let rt_vcpu = {
        #[cfg(target_arch = "aarch64")]
        { let tcb = rt.tcb_obj; tcb != 0 && crate::object::tcb_vcpu(tcb).is_some() }
        #[cfg(not(target_arch = "aarch64"))]
        { false }
    };
    for i in 0..cnt {
        let r = map.get(i).copied().unwrap_or(-1);
        let v = crate::arch::sanitise_register_info(r, vals[i], rt_vcpu);
        if r >= 0 {
            // Frame/general register: write the trap frame word directly,
            // sanitised per arch (seL4 copyMRsFaultReply sanitiseRegister).
            if (r as usize) < rt.regs.len() { rt.regs[r as usize] = v; }
            if r == regs::TLS_BASE { rt.tls_base = v; }
        } else if r == regs::TLS_BASE {
            rt.tls_base = v;
        } else if r == regs::EXTRA_REG {
            rt.extra_gp = v;
        }
    }
}

/// seL4 `copyMRsFaultReply(msgID=TimeoutReply)`: copy the first `n` context
/// registers (frameRegisters ++ gpRegisters) from the reply into the timed-out
/// thread's saved context.
fn copy_fault_reply_ctx(sender: usize, receiver: usize, n: usize) {
    let st = task_ref(sender);
    let mut vals = [0u64; 64];
    let mut cnt = n.min(regs::N_CTX).min(64);
    for i in 0..cnt {
        if i < MR_COUNT {
            vals[i] = regs::get_mr(&st.regs, i);
        } else if ipc_buf::has(st) {
            vals[i] = ipc_buf::read(st, IPC_W_MSG + i);
        }
    }
    let rt = task_mut(receiver);
    let rt_vcpu = {
        #[cfg(target_arch = "aarch64")]
        { let tcb = rt.tcb_obj; tcb != 0 && crate::object::tcb_vcpu(tcb).is_some() }
        #[cfg(not(target_arch = "aarch64"))]
        { false }
    };
    for i in 0..cnt {
        let v = crate::arch::sanitise_register_info(regs::ctx_reg_id(i), vals[i], rt_vcpu);
        regs::ctx_set(&mut rt.regs, &mut rt.tls_base, &mut rt.extra_gp, i, v);
    }
    rt.regs_valid = true;
    let _ = &mut cnt;
}

/// seL4 `sendIPC` for an Endpoint capability.
pub(crate) fn send_ipc(blocking: bool, do_call: bool, badge: u64,
                      can_grant: bool, can_grant_reply: bool, can_donate: bool,
                      thread: usize, ep_id: u64) {
    {
        let _l = crate::sync::sched_lock();
        let e = ep(ep_id);
        if let Some(dest) = e.receivers.pop() {
            clear_queue_slot(dest, false);
            do_ipc_transfer(thread, Some(ep_id), badge, can_grant, dest);
            let reply_obj = task_ref(dest).pending_reply_obj;
            task_mut(dest).pending_reply_obj = 0;
            let sender_fault = task_ref(thread).fault.ty;
            if do_call || sender_fault != FAULT_NULL {
                if (can_grant || can_grant_reply) && reply_obj != 0 {
                    // seL4 reply_link_caller: the reply's replyTCBPtr names the
                    // caller; the caller's pending_reply_obj names the reply
                    // (no call-sequence counter, matching seL4).
                    crate::object::reply_obj_set(reply_obj, thread as i32);
                    let ct = task_mut(thread);
                    ct.saved_reply_obj = ct.pending_reply_obj;
                    ct.pending_reply_obj = reply_obj;
                    ct.state = ST_BLOCKED;
                    ct.blk_kind = BLK_REPLY;
                    if can_donate && sender_fault != FAULT_TIMEOUT
                        && donate_sc_locked(thread, dest)
                    {
                        let dsc = task_ref(dest).sc_obj;
                        if dsc != 0 { crate::object::reply_obj_push_sc(reply_obj, dsc); }
                    }
                } else {
                    // seL4 endpoint.c: Call without Grant/GrantReply -> Inactive.
                    task_mut(thread).state = ST_INACTIVE;
                }
                let dt = task_mut(dest);
                dt.state = ST_RUNNABLE;
                dt.blk_kind = BLK_NONE;
                let dest_sc = dt.sc_obj;
                rq_enqueue_locked(dest);
                // seL4 sendIPC: refill_unblock_check for a sporadic SC becoming
                // active (seL4 sendIPC EPState_Recv path).
                if dest_sc != 0 && crate::object::sc_live(dest_sc) {
                    crate::object::sc_refill_unblock(dest_sc, crate::clock::now());
                }
                request_resched();
            } else {
                // seL4 sendIPC (EPState_Recv, non-call): if the sender has a
                // scheduling context and the receiver has none, donate it.
                if can_donate && task_ref(dest).sc_obj == 0 {
                    let _ = donate_sc_locked(thread, dest);
                }
                let t = task_mut(thread);
                t.state = ST_RUNNABLE;
                let dt = task_mut(dest);
                dt.state = ST_RUNNABLE;
                dt.blk_kind = BLK_NONE;
                let dest_sc = dt.sc_obj;
                rq_enqueue_locked(dest);
                if dest_sc != 0 && crate::object::sc_live(dest_sc) {
                    crate::object::sc_refill_unblock(dest_sc, crate::clock::now());
                }
                request_resched();
            }
        } else if blocking {
            let t = task_mut(thread);
            t.state = ST_BLOCKED;
            t.blk_kind = BLK_SEND;
            t.blk_obj = ep_id;
            t.blk_badge = badge;
            t.blk_can_grant = can_grant;
            t.blk_can_grant_reply = can_grant_reply;
            t.blk_is_call = do_call;
            e.senders.push(thread);
            t.queued_send_ep = ep_id;
            // seL4 scheduleTCB: the current thread is no longer schedulable, so
            // request a new thread at the trap return point.
            request_resched();
        } else {
            // seL4 scheduleTCB: a non-blocking send that cannot proceed leaves
            // the thread Runnable (still schedulable), so the scheduler must
            // keep it on the ready queue / not strand it.
            let t = task_mut(thread);
            if t.state == ST_RUNNABLE || t.state == ST_RESTART {
                t.state = ST_RUNNABLE;
                rq_enqueue_locked(thread);
            }
        }
    }
}

/// seL4 `receiveIPC` for an Endpoint capability.
pub(crate) fn receive_ipc(thread: usize, ep_id: u64, is_blocking: bool, reply_obj: u64, recv_can_grant: bool) {
    // seL4 receiveIPC (MCS): an unexecuted reply object owned by another TCB
    // is cancelled before the receive proceeds (reply_tcb != NULL && != thread
    // -> cancelIPC(reply_tcb)).
    if reply_obj != 0 {
        if let Some(caller) = crate::object::reply_obj_info(reply_obj) {
            if caller >= 0 && caller as usize != thread {
                let c = caller as usize;
                // seL4 cancelIPC(reply_tcb): the reply object may be owned by a
                // caller BlockedOnReply (Call) or by a callee BlockedOnReceive
                // (replyTCB set when that receive blocked). Cancel either.
                let blocked = valid_tid(c) && task_ref(c).state == ST_BLOCKED
                    && matches!(task_ref(c).blk_kind, BLK_REPLY | BLK_RECV);
                if blocked {
                    let _l = crate::sync::sched_lock();
                    let t = task_mut(c);
                    if t.pending_reply_obj == reply_obj {
                        crate::object::reply_obj_set(reply_obj, -1);
                        t.pending_reply_obj = 0;
                    }
                    if t.blk_kind == BLK_RECV { dequeue_from_eps(c); }
                    t.blk_kind = BLK_NONE;
                    t.state = ST_INACTIVE;
                    let _ = return_donated_sc_locked(c);
                }
            }
        }
    }
    // Check for a pending signal on the thread's bound notification.
    let ntfn = task_ref(thread).bound_ntfn;
    if ntfn != 0 && crate::object::notification_state(ntfn) == crate::object::NTFN_ACTIVE {
        complete_signal(ntfn, thread);
        return;
    }
    {
        let _l = crate::sync::sched_lock();
        let e = ep(ep_id);
        if let Some(sender) = e.senders.pop() {
            clear_queue_slot(sender, true);
            let badge = task_ref(sender).blk_badge;
            let can_grant = task_ref(sender).blk_can_grant;
            let can_grant_reply = task_ref(sender).blk_can_grant_reply;
            let do_call = task_ref(sender).blk_is_call;
            do_ipc_transfer(sender, Some(ep_id), badge, can_grant, thread);
            let sender_fault = task_ref(sender).fault.ty;
            if do_call || sender_fault != FAULT_NULL {
                if can_grant || can_grant_reply {
                    if reply_obj != 0 {
                        let rt = task_mut(thread);
                        rt.pending_reply_obj = 0;
                        rt.blk_kind = BLK_NONE;
                        let st = task_mut(sender);
                        st.saved_reply_obj = st.pending_reply_obj;
                        st.pending_reply_obj = reply_obj;
                        crate::object::reply_obj_set(reply_obj, sender as i32);
                        crate::object::reply_obj_set_grant(reply_obj, recv_can_grant);
                        st.state = ST_BLOCKED;
                        st.blk_kind = BLK_REPLY;
                        if task_ref(sender).sc_obj != 0 && task_ref(thread).sc_obj == 0
                            && donate_sc_locked(sender, thread)
                        {
                            let dsc = task_ref(thread).sc_obj;
                            if dsc != 0 { crate::object::reply_obj_push_sc(reply_obj, dsc); }
                        }
                    } else {
                        task_mut(sender).state = ST_INACTIVE;
                    }
                } else {
                    task_mut(sender).state = ST_INACTIVE;
                }
            } else {
                let st = task_mut(sender);
                st.state = ST_RUNNABLE;
                st.blk_kind = BLK_NONE;
                let ssc = st.sc_obj;
                rq_enqueue_locked(sender);
                if ssc != 0 && crate::object::sc_live(ssc) {
                    crate::object::sc_refill_unblock(ssc, crate::clock::now());
                }
            }
            let t = task_mut(thread);
            t.state = ST_RUNNABLE;
            t.blk_kind = BLK_NONE;
            t.pending_reply_obj = if reply_obj != 0 { reply_obj } else { 0 };
            return;
        }
        if is_blocking {
            // seL4 receiveIPC (MCS): if this is a blocking receive and we had no
            // pending notification, return any SC donated through the thread's
            // bound notification so the thread can passively wait for donations
            // from endpoint callers (maybeReturnSchedContext) (A33).
            if ntfn != 0 && task_ref(thread).sc_donated_from >= 0 {
                let _ = return_donated_sc_locked(thread);
            }
            let t = task_mut(thread);
            t.state = ST_BLOCKED;
            t.blk_kind = BLK_RECV;
            t.blk_obj = ep_id;
            t.pending_reply_obj = reply_obj;
            // seL4 receiveIPC: replyPtr->replyTCB = reply_tcb_new(thread, ...)
            // while the callee is blocked on receive (reply_obj_info exposes
            // this to a later receiveIPC's cancelIPC check).
            if reply_obj != 0 {
                crate::object::reply_obj_set(reply_obj, thread as i32);
                // seL4 receiveIPC: replyTCB.replyCanGrant = the Recv endpoint
                // cap's capCanGrant (the replier's grant right).
                crate::object::reply_obj_set_grant(reply_obj, recv_can_grant);
            }
            e.receivers.push(thread);
            t.queued_recv_ep = ep_id;
        } else {
            let t = task_mut(thread);
            // seL4 doNBRecvFailedTransfer: a non-blocking receive with nothing
            // pending reports badge 0 and a zero-length MessageInfo.
            t.last_badge = 0;
            regs::set(&mut t.regs, regs::BADGE_REG, 0);
            regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 0));
            // Leave the thread Runnable: keep it enqueued so the scheduler
            // does not strand it.
            if t.state == ST_RUNNABLE || t.state == ST_RESTART {
                t.state = ST_RUNNABLE;
                rq_enqueue_locked(thread);
            }
        }
    }
    if is_blocking { request_resched(); }
}

pub(crate) fn complete_signal(ntfn: u64, thread: usize) {
    if let Some(badge) = crate::object::notification_take_active(ntfn) {
        maybe_donate_ntfn_sc(thread, ntfn);
        let t = task_mut(thread);
        t.last_badge = badge;
        regs::set(&mut t.regs, regs::BADGE_REG, badge);
        // seL4 completeSignal: after donating the notification's SC, run
        // refill_unblock_check if the thread now runs on that sporadic SC and
        // it is not the current SC (so the first activation uses the full
        // replenished window).
        let sc = t.sc_obj;
        let cur_sc = if cur_tid() != 0 { task_ref(cur_tid()).sc_obj } else { 0 };
        if sc != 0 && sc != cur_sc && crate::object::sc_live(sc) {
            crate::object::sc_refill_unblock(sc, crate::clock::now());
        }
    }
}

/// seL4 `receiveSignal`: wait on a Notification.
pub(crate) fn receive_signal(thread: usize, ntfn_id: u64, is_blocking: bool) {
    if !is_blocking {
        if crate::object::notification_state(ntfn_id) == crate::object::NTFN_ACTIVE {
            complete_signal(ntfn_id, thread);
            return;
        }
        let t = task_mut(thread);
        t.last_badge = 0;
        regs::set(&mut t.regs, regs::BADGE_REG, 0);
        return;
    }
    // seL4 receiveSignal: maybeReturnSchedContext before blocking so the
    // thread can passively wait for SC donations.
    if task_ref(thread).bound_ntfn != 0 && task_ref(thread).sc_donated_from >= 0 {
        let _ = return_donated_sc_locked(thread);
    }
    // Atomically consume a pending signal or queue as waiter (lost-wakeup fix).
    match crate::object::notification_try_wait(ntfn_id, thread) {
        Some(badge) => {
            let t = task_mut(thread);
            t.last_badge = badge;
            regs::set(&mut t.regs, regs::BADGE_REG, badge);
        }
        None => {
            {
                let t = task_mut(thread);
                t.state = ST_BLOCKED;
                t.blk_kind = BLK_NOTIFY;
                t.blk_obj = ntfn_id;
            }
            request_resched();
        }
    }
}

/// seL4 `replyFromKernel_error`: write the syscall error into the thread's
/// MessageInfo + MRs.
pub(crate) fn reply_from_kernel_error(tid: usize) {
    let e = error::get();
    let lf = error::get_lookup_fault();
    let t = task_mut(tid);
    regs::set(&mut t.regs, regs::BADGE_REG, 0);
    let mut len = 0u64;
    let mut set_mr = |t: &mut Task, i: usize, v: u64| {
        if i < MR_COUNT { regs::set_mr(&mut t.regs, i, v); }
        else if ipc_buf::has(t) { ipc_buf::write(t, IPC_W_MSG + i, v); }
        if (i as u64) + 1 > len { len = (i as u64) + 1; }
    };
    match e.ty {
        SE_INVALID_ARGUMENT => set_mr(t, 0, e.invalid_argument_number),
        SE_INVALID_CAPABILITY => set_mr(t, 0, e.invalid_cap_number),
        SE_ILLEGAL_OPERATION => {}
        SE_RANGE_ERROR => { set_mr(t, 0, e.range_error_min); set_mr(t, 1, e.range_error_max); }
        SE_ALIGNMENT_ERROR => {}
        SE_FAILED_LOOKUP => {
            // seL4 replyFromKernel_error: MR0 = failedLookupWasSource ? 1 : 0,
            // then setMRs_lookup_failure(offset=1): MR1 = lufType + 1,
            // MR2 = bitsLeft, MR3 = bitsFound/guardFound, MR4 = guard bitsFound.
            set_mr(t, 0, if e.failed_lookup_was_source { 1 } else { 0 });
            set_mr(t, 1, lf.ty + 1);
            match lf.ty {
                LUF_MISSING_CAPABILITY => set_mr(t, 2, lf.bits_left),
                LUF_DEPTH_MISMATCH => { set_mr(t, 2, lf.bits_left); set_mr(t, 3, lf.bits_found); }
                LUF_GUARD_MISMATCH => { set_mr(t, 2, lf.bits_left); set_mr(t, 3, lf.guard_found); set_mr(t, 4, lf.bits_found); }
                _ => {}
            }
        }
        SE_TRUNCATED_MESSAGE | SE_DELETE_FIRST | SE_REVOKE_FIRST => {}
        SE_NOT_ENOUGH_MEMORY => set_mr(t, 0, e.memory_left),
        _ => {}
    }
    let mi = mi_new(e.ty, 0, 0, len);
    regs::set(&mut t.regs, regs::MSGINFO_REG, mi);
}

pub(crate) fn reply_from_kernel_success_empty(tid: usize) {
    let t = task_mut(tid);
    regs::set(&mut t.regs, regs::BADGE_REG, 0);
    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 0));
}

// ---- SC donation (MCS) ----
#[inline(always)]
pub(crate) fn donate_sc_locked(caller: usize, rid: usize) -> bool {
    if rid == caller { return false; }
    let ct = task_ref(caller);
    // seL4: donation is keyed on tcbSchedContext != NULL, not period != 0; a
    // round-robin SC has period == 0 but is still a scheduling context.
    if ct.sc_obj == 0 || !crate::object::sc_live(ct.sc_obj) { return false; }
    let rt = task_ref(rid);
    if rt.sc_obj != 0 || rt.sc_donated_from >= 0 { return false; }
    let obj = ct.sc_obj;
    task_mut(caller).set_sc(0);
    {
        let r = task_mut(rid);
        r.set_sc(obj);
        r.sc_donated_from = caller as i32;
        // seL4 schedContext_donate: sc->scTcb = dest.
        if !r.sc_ptr.is_null() { unsafe { (*r.sc_ptr).tcb = rid as i32; } }
    }
    true
}

#[inline(always)]
pub(crate) fn return_donated_sc_locked(tid: usize) -> bool {
    let srv = task_ref(tid);
    let donor = srv.sc_donated_from;
    if donor < 0 { return false; }
    let d = donor as usize;
    let obj = srv.sc_obj;
    {
        let s = task_mut(tid);
        s.set_sc(0);
        s.sc_donated_from = -1;
    }
    if d < task_count() && d != 0 {
        let c = task_mut(d);
        c.set_sc(obj);
        if !c.sc_ptr.is_null() { unsafe { (*c.sc_ptr).tcb = d as i32; } }
    }
    true
}

/// seL4 `schedContext_donate` fastpath form + `reply_push(sc, reply)`:
/// the caller's live SC is moved to the passive receiver and the reply object
/// is pushed onto the SC's call stack (reply->replySC = sc only for the head).
/// Preconditions verified by the caller: caller has a live SC, receiver has
/// none, receiver is not currently inside a call stack, and reply != 0.
/// Returns the donated SC object id (0 on failure, no state modified).
#[inline(always)]
pub(crate) fn fastpath_donate_sc_push(caller: usize, dest: usize, reply_obj: u64) {
    let tb = tasks_base();
    fastpath_donate_sc_push_t(tb, caller, dest, reply_obj);
}

/// Same as [`fastpath_donate_sc_push`] with the task-table base already
/// snapshotted by the fastpath (avoids repeated atomic table loads).
#[inline(always)]
pub(crate) fn fastpath_donate_sc_push_t(
    tbase: *const *mut Task, caller: usize, dest: usize, reply_obj: u64,
) {
    let ct = unsafe { task_at(tbase, caller) };
    let sc = ct.sc_obj;
    let sc_ptr = ct.sc_ptr;
    debug_assert!(sc != 0 && !sc_ptr.is_null());
    debug_assert!(unsafe { task_at(tbase, dest) }.sc_obj == 0 && dest != caller);
    // seL4 fastpath_call MCS: the SC is moved to the passive dest by pointer
    // only (tcbSchedContext = sc, scTcb = dest), then reply_push(sc, reply)
    // links the reply object as the SC's call-stack head.
    {
        let c = unsafe { task_mut_at(tbase, caller) };
        c.sc_obj = 0;
        c.sc_ptr = core::ptr::null_mut();
    }
    {
        let r = unsafe { task_mut_at(tbase, dest) };
        r.sc_obj = sc;
        r.sc_ptr = sc_ptr;
        r.sc_donated_from = caller as i32;
        // seL4 fastpath_call MCS: sc->scTcb = dest.
        if !sc_ptr.is_null() { unsafe { (*sc_ptr).tcb = dest as i32; } }
    }
    // seL4 fastpath_call MCS: link the reply to the caller (replyTCBPtr) and
    // push it onto the donated SC's call stack in one ReplyState pass.
    crate::object::reply_obj_link_and_push_sc(reply_obj, crate::object::reply_state_at(reply_obj), caller as i32, sc, sc_ptr);
}

/// seL4 `schedContext_donate(sc, caller)` on the ReplyRecv fastpath: the server
/// `tid` returns the SC it holds to `caller` (the thread that donated it) and
/// becomes passive. Both tids are validated by the caller and the donation
/// relation was verified (`srv.sc_donated_from == caller`).
#[inline(always)]
pub(crate) fn fastpath_return_sc_to_caller(tid: usize, caller: usize) {
    fastpath_return_sc_to_caller_t(tasks_base(), tid, caller);
}

/// Same as [`fastpath_return_sc_to_caller`] with the task-table base already
/// snapshotted by the fastpath.
#[inline(always)]
pub(crate) fn fastpath_return_sc_to_caller_t(
    tbase: *const *mut Task, tid: usize, caller: usize,
) {
    let srv = unsafe { task_at(tbase, tid) };
    let obj = srv.sc_obj;
    let sc_ptr = srv.sc_ptr;
    debug_assert!(srv.sc_donated_from == caller as i32);
    {
        let s = unsafe { task_mut_at(tbase, tid) };
        s.sc_obj = 0;
        s.sc_ptr = core::ptr::null_mut();
        s.sc_donated_from = -1;
    }
    {
        let c = unsafe { task_mut_at(tbase, caller) };
        c.sc_obj = obj;
        c.sc_ptr = sc_ptr;
        // seL4 fastpath_reply_recv MCS: sc->scTcb = caller.
        if !sc_ptr.is_null() { unsafe { (*sc_ptr).tcb = caller as i32; } }
    }
}

/// Cancel blocked senders with matching badge on an Endpoint (CNode_CancelBadgedSends).
pub fn cancel_badged_sends(ep_id: u64, badge: u64) -> u64 {
    let _l = crate::sync::sched_lock();
    let e = ep(ep_id);
    let mut keep: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
    let mut n = 0u64;
    let tc = task_count();
    while let Some(sid) = e.senders.pop() {
        if sid < tc && task_ref(sid).blk_badge == badge && task_ref(sid).blk_kind == BLK_SEND {
            clear_queue_slot(sid, true);
            if task_ref(sid).state == ST_BLOCKED {
                let t = task_mut(sid);
                t.blk_kind = BLK_NONE;
                t.state = ST_RUNNABLE;
                rq_enqueue_locked(sid);
            }
            n += 1;
        } else {
            keep.push(sid);
        }
    }
    for k in keep { e.senders.push(k); }
    n
}
