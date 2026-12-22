//! Endpoint IPC object: send/recv/call/reply and notification signalling.

#![allow(unused_imports)]
use super::*;
use crate::error::{ERR_PEER_DIED, ERR_REVOKED, ERR_TIMEOUT};

/// Reset every endpoint's queues (fresh scheduling round). Endpoint wait
/// queues live in the object table's EPQ side table now (object::endpoint_queue),
/// recreated fresh with the object table each kernel round — nothing static to
/// reset here.
pub(crate) fn reset_eps() {}

/// Clear a task's "queued on sender/receiver queue" slot (when it is popped or
/// removed from a queue by someone else).
#[inline]
pub(crate) fn clear_queue_slot_pub(tid: usize, sender: bool) { clear_queue_slot(tid, sender) }
pub(crate) fn clear_queue_slot(tid: usize, sender: bool) {
    if tid == 0 || tid >= MAX_TASKS { return; }
     {
        if sender { task_mut(tid).queued_send_ep = NO_EP; }
        else { task_mut(tid).queued_recv_ep = NO_EP; }
    }
}

/// A fallback endpoint queue for an invalid/dead endpoint id (capability checks
/// reject such ids at the syscall boundary; this keeps a race from panicking).
/// Fallback queue for an invalid endpoint id. Protected by `sync::SCHED`
/// (all callers of `ep()` hold the scheduler/BKL path).
static DUMMY_EP: crate::sync::SyncCell<Endpoint> =
    crate::sync::SyncCell::new(Endpoint { senders: WaitQ::new(), receivers: WaitQ::new() });

/// Endpoint object-table index for endpoint argument `idx`, or None.
pub(crate) fn ep_obj_index(idx: u64) -> Option<usize> {
    crate::object::endpoint_index(idx)
}

/// Endpoint wait-queue object by object-table index.
pub(crate) fn epq_at(i: usize) -> Option<&'static mut Endpoint> {
    crate::object::endpoint_queue_by_index(i)
}

/// Wake every task blocked on endpoint `q` (endpoint destruction): blocked
/// senders/receivers are unblocked with ERR_REVOKED. seL4: deleting an
/// endpoint aborts its waiters.
pub fn abort_endpoint_waiters(q: &mut Endpoint) {
    let _l = crate::sync::sched_lock();
     {
        while let Some(tid) = q.senders.pop() {
            clear_queue_slot(tid, true);
            if tid < MAX_TASKS {
                let t = task_mut(tid);
                if t.state == ST_BLOCKED {
                    t.blk_kind = 0;
                    t.result = ERR_REVOKED;
                    t.state = ST_RUNNABLE;
                    rq_enqueue_locked(tid);
                }
            }
        }
        while let Some(tid) = q.receivers.pop() {
            clear_queue_slot(tid, false);
            if tid < MAX_TASKS {
                let t = task_mut(tid);
                if t.state == ST_BLOCKED {
                    t.blk_kind = 0;
                    t.result = ERR_REVOKED;
                    t.state = ST_RUNNABLE;
                    rq_enqueue_locked(tid);
                }
            }
        }
    }
}

/// Remove `tid` from the endpoint sender/receiver wait-queue(s) it is currently
/// queued on (a dying task must never be woken later). O(1): the task records
/// the (at most two) endpoint object-table indices it was pushed onto, so we
/// never scan all endpoints (issue #21).
pub(crate) fn dequeue_from_eps(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
     {
        let t = task_mut(tid);
        let se = t.queued_send_ep;
        if se != NO_EP {
            if let Some(q) = epq_at(se as usize) { q.senders.remove(tid); }
            t.queued_send_ep = NO_EP;
        }
        let re = t.queued_recv_ep;
        if re != NO_EP {
            if let Some(q) = epq_at(re as usize) { q.receivers.remove(tid); }
            t.queued_recv_ep = NO_EP;
        }
        // Reply-cap model: if this task is waiting for a reply that a server
        // already holds, the server's reply capability becomes invalid (its
        // target is gone) — clear it so a late SYS_REPLY cannot deliver into a
        // dead/reused TCB.
        let srv = t.call_server;
        t.call_server = -1;
        if srv >= 0 && (srv as usize) < MAX_TASKS {
            let st = task_mut(srv as usize);
            if st.pending_reply_to == tid as i16 {
                st.pending_reply_to = -1;
                st.pending_reply_ep = 0;
            }
        }
    }
}

/// Endpoint wait queues for endpoint argument `idx` (an Endpoint object id).
/// Invalid/dead ids yield a private dummy queue; capability checks reject such
/// ids at the syscall boundary before any queue operation.
pub(crate) fn ep_obj_mut(idx: u64) -> &'static mut Endpoint { ep(idx) }
pub(crate) fn ep(idx: u64) -> &'static mut Endpoint {
    match crate::object::endpoint_queue(idx) {
        Some(q) => q,
        None => unsafe { &mut *DUMMY_EP.get() },
    }
}

/// Check that `tid` holds a capability for endpoint `idx` with `need` rights.
/// The badge of the sender's endpoint capability for `idx` (0 if none). Used as
/// the delivery badge so a receiver can identify the sender of a message on a
/// shared endpoint (seL4-style).
pub(crate) fn ep_cap_badge(tid: usize, idx: u64) -> u64 {
    // Per-task endpoint index (endpoint id -> badge); small dynamic list.
    task_caps(tid).ep_badge_of(idx)
}

pub(crate) fn check_ep_cap(tid: usize, idx: u64, need: Rights) -> bool {
    task_caps(tid).ep_rights_has(idx, need)
}

/// Install a set of transferred caps into a task's table; record the first slot.
pub(crate) fn install_xfer(tid: usize, xfer: &CapXfer, from: usize) {
    let rt = task_mut(tid);
    // Clear the "last received cap" FIRST: if this message carries no caps, the
    // caller's last_cap_slot() must report none, not a STALE slot from an earlier
    // message. Under concurrent sessions (e.g. sqfs serve_server_session with 2
    // clients) a stale slot made the server read the wrong shared buffer -> fault.
    rt.last_recv_slot = -1;
    rt.has_cap = false;
    rt.recv_cap_n = 0;
    let mut first = -1i16;
    let root = task_caps_mut(tid);
    for i in 0..xfer.n {
        let c = xfer.caps[i];
        if c.kind == ObjKind::Empty {
            continue;
        }
        // Preserve the derivation link: the receiver's copy is a child of the
        // sender's capability instance, and the badge is the sender's badge when
        // it has one (seL4: transfer mints a badged cap, revocable via the parent).
        if let Some(slot) = root.mint_from(c.kind, c.rights, from as u64, c.id) {
            if first < 0 {
                first = slot as i16;
            }
            let n = rt.recv_cap_n as usize;
            if n < MAX_XFER_CAPS {
                rt.recv_cap_slots[n] = slot as u16;
                rt.recv_cap_n = (n + 1) as u8;
            }
        }
    }
    if first >= 0 {
        rt.last_recv_slot = first;
        rt.has_cap = true;
    }
}

/// send(ep, word, optional single cap). Blocks until a receiver arrives.
#[allow(dead_code)]
pub fn send(tid: usize, idx: u64, word: u64, cap: Option<Cap>) {
    let mut m = Msg::one(word);
    if let Some(c) = cap {
        m.xfer.caps[0] = c;
        m.xfer.n = 1;
    }
    send_words_badged(tid, idx, ep_cap_badge(tid, idx), m);
}

/// send with up to MAX_XFER_CAPS capabilities attached. Blocks until a receiver.
#[allow(dead_code)]
pub fn send_multi(tid: usize, idx: u64, word: u64, xfer: CapXfer) {
    let mut m = Msg::one(word);
    m.xfer = xfer;
    send_words_badged(tid, idx, ep_cap_badge(tid, idx), m);
}

/// seL4 MCS SC donation: when `caller` issues a Call to a passive server `rid`
/// (one with no scheduling context of its own), move the caller's SC fields to
/// the server for the duration of the Call. The caller is blocked waiting for
/// the reply, so it cannot run without its SC; the server then runs on the
/// caller's budget. Replenishment (sc_tick) still applies to whichever task
/// currently holds the SC. Returns true if a donation happened.
pub(crate) fn donate_sc_to_server_locked(caller: usize, rid: usize) -> bool {
    let ct = task(caller);
    if ct.sc_period == 0 { return false; } // caller has no SC (unbounded)
    let rt = task(rid);
    if rt.sc_period != 0 || rt.sc_donated_from >= 0 { return false; } // server already has an SC
    if rid == caller { return false; }
    // Move the SC state from caller to server.
    let (b, per, rem, pend, obj, idx) = (
        ct.sc_budget, ct.sc_period, ct.sc_remaining, ct.sc_period_end, ct.sc_obj, ct.sc_refill_idx,
    );
    {
        let c = task_mut(caller);
        c.sc_budget = 0;
        c.sc_period = 0;
        c.sc_remaining = 0;
        c.sc_period_end = 0;
        c.sc_obj = 0;
        c.sc_refill_idx = 0;
    }
    let r = task_mut(rid);
    r.sc_budget = b;
    r.sc_period = per;
    r.sc_remaining = rem;
    r.sc_period_end = pend;
    r.sc_obj = obj;
    r.sc_refill_idx = idx;
    r.sc_donated_from = caller as i16;
    true
}

/// Return a donated SC from server `tid` (after it replies to its caller) to
/// the donor recorded in sc_donated_from. The remaining budget the server did
/// not use goes back to the caller (seL4: the SC is returned on Reply).
pub(crate) fn return_donated_sc_locked(tid: usize) -> bool {
    let srv = task(tid);
    let donor = srv.sc_donated_from;
    if donor < 0 { return false; }
    let d = donor as usize;
    let (b, per, rem, pend, obj, idx) = (
        srv.sc_budget, srv.sc_period, srv.sc_remaining, srv.sc_period_end, srv.sc_obj, srv.sc_refill_idx,
    );
    {
        let s = task_mut(tid);
        s.sc_budget = 0;
        s.sc_period = 0;
        s.sc_remaining = 0;
        s.sc_period_end = 0;
        s.sc_obj = 0;
        s.sc_refill_idx = 0;
        s.sc_donated_from = -1;
    }
    if d < MAX_TASKS && d != 0 {
        let c = task_mut(d);
        c.sc_budget = b;
        c.sc_period = per;
        c.sc_remaining = rem;
        c.sc_period_end = pend;
        c.sc_obj = obj;
        c.sc_refill_idx = idx;
    }
    true
}

/// Deliver `msg` from `from` into `rid`'s result slots (capped by how many words
/// the receiver asked for) and install any transferred capabilities.
pub(crate) fn deliver_pub(from: usize, rid: usize, msg: &Msg) { deliver(from, rid, msg) }
pub(crate) fn deliver(from: usize, rid: usize, msg: &Msg) {
    let want = task(rid).msg_nwords;
    let take = if want == 0 { msg.len } else { core::cmp::min(want, msg.len) };
    let rt = task_mut(rid);
    for i in 0..take {
        rt.msg.words[i] = msg.words[i];
    }
    rt.msg.len = take;
    rt.msg.label = msg.label;
    rt.result = if take > 0 { rt.msg.words[0] } else { 0 };
    rt.last_badge = msg.badge;
    // Install the one-shot reply binding ONLY for an incoming Call (reply_to >= 0).
    // A plain send (reply_to < 0: e.g. a server's nested IPC to a driver) must NOT
    // clear the pending Call reply: the server may be mid-Call doing nested
    // send/recv yet still owes the original caller a reply. (seL4 keeps the reply
    // capability in the thread context across such nesting.)
    if msg.reply_to >= 0 {
        let caller_u = msg.reply_to as usize;
        if caller_u != 0 && caller_u < MAX_TASKS && rid != caller_u {
            let _ = donate_sc_to_server_locked(caller_u, rid);
        }
        let seq = if (msg.reply_to as usize) < MAX_TASKS {
            task(msg.reply_to as usize).call_seq
        } else { 0 };
        rt.pending_reply_to = msg.reply_to;
        rt.pending_reply_ep = msg.reply_ep;
        rt.pending_reply_seq = seq;
        // The caller now waits on this server's reply capability (no endpoint
        // queue: seL4 reply-cap model).
        if (msg.reply_to as usize) < MAX_TASKS {
            task_mut(msg.reply_to as usize).call_server = rid as i16;
        }
    }
    if msg.xfer.n > 0 {
        install_xfer(rid, &msg.xfer, from);
    }
}

/// Send a multi-word message: direct-handoff to the oldest waiting receiver, or
/// queue this sender (payload stays in its own TCB — concurrent senders don't
/// overwrite each other). Blocks until a receiver rendezvouses.
#[allow(dead_code)]
pub fn send_words(tid: usize, idx: u64, msg: Msg) {
    send_words_badged(tid, idx, ep_cap_badge(tid, idx), msg);
}

/// seL4 Send: the badge comes from the exact endpoint capability (slot) the
/// sender used, so a client holding a distinctly-badged cap is demultiplexed.
pub fn send_words_badged(tid: usize, idx: u64, badge: u64, msg: Msg) {
    if !check_ep_cap(tid, idx, Rights::WRITE) {
        serial::write_str("[mk]   IPC denied: no SEND cap for ep ");
        serial::write_u64(idx);
        serial::write_str("\n");
        kill_current();
    }
    let mut msg = msg;
    msg.badge = badge;
    let mut switch = None;
    {
        let _l = crate::sync::sched_lock();
        let e = ep(idx);
        if let Some(rid) = e.receivers.pop() {
            // FASTPATH: a receiver is already blocked. Deliver the message and
            // hand the CPU straight to it instead of blocking + rescheduling.
            clear_queue_slot(rid, false);
            deliver(tid, rid, &msg);
            task_mut(rid).state = ST_RUNNABLE; // runnable, not enqueued (direct)
            // Prepare the hand-off to the receiver in the SAME critical section we
            // delivered in — one lock acquisition instead of two (halves this
            // core's global-lock traffic, the cost that serializes cores).
            switch = switch_prep_locked(rid, true);
        } else {
            // No receiver waiting: park the sender with its payload in its TCB.
            task_mut(tid).msg = msg;
            task_mut(tid).msg_nwords = msg.len;
            e.senders.push(tid);
            task_mut(tid).queued_send_ep = ep_obj_index(idx).map(|i| i as i32).unwrap_or(NO_EP);
            block_current(idx, 1);
        }
    }
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        // Direct hand-off: run the receiver now; this sender resumes (RUNNABLE,
        // re-enqueued by switch_prep) when the receiver later yields/blocks/exits.
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
        return;
    }
    schedule();
}

/// Non-blocking send (seL4 NBSend): if a receiver is already waiting on the
/// endpoint, deliver the message directly (and wake it) without blocking;
/// otherwise return false and do NOT queue the message.
#[allow(dead_code)]
pub fn nb_send(tid: usize, idx: u64, msg: Msg) -> bool {
    if !check_ep_cap(tid, idx, Rights::WRITE) { return false; }
    let mut msg = msg;
    msg.badge = ep_cap_badge(tid, idx);
    let _l = crate::sync::sched_lock();
    let e = ep(idx);
    if let Some(rid) = e.receivers.pop() {
        clear_queue_slot(rid, false);
        deliver(tid, rid, &msg);
        task_mut(rid).state = ST_RUNNABLE;
        rq_enqueue_locked(rid);
        return true;
    }
    false
}

/// Cancel every blocked sender on endpoint `idx` whose message badge == `badge`
/// (seL4 Endpoint_CancelBadgedSends). Cancelled senders are woken (their SEND
/// returns); other senders stay queued. Returns the number cancelled.
pub fn cancel_badged_sends(tid: usize, idx: u64, badge: u64) -> u64 {
    if !check_ep_cap(tid, idx, Rights::WRITE) { return 0; }
    let _l = crate::sync::sched_lock();
    let e = ep(idx);
    let mut n = 0u64;
    // Drain the queue and re-push the survivors (preserves FIFO order).
    let mut keep: [usize; MAX_TASKS] = [0; MAX_TASKS];
    let mut kn = 0usize;
    while let Some(sid) = e.senders.pop() {
        if sid < MAX_TASKS && task(sid).msg.badge == badge && task(sid).blk_kind == 1 {
            clear_queue_slot(sid, true);
            if task(sid).state == ST_BLOCKED {
                task_mut(sid).blk_kind = 0;
                task_mut(sid).result = ERR_REVOKED;
                task_mut(sid).state = ST_RUNNABLE;
                rq_enqueue_locked(sid);
            }
            n += 1;
        } else if kn < MAX_TASKS {
            keep[kn] = sid; kn += 1;
        }
    }
    for k in 0..kn { e.senders.push(keep[k]); }
    n
}

/// seL4 YieldTo: yield the CPU to the oldest task blocked on endpoint `idx`
/// (receiver or sender), if any. Returns true if a task was woken.
pub fn yield_to(tid: usize, idx: u64) -> bool {
    let _l = crate::sync::sched_lock();
    let e = ep(idx);
    let woken = if let Some(rid) = e.receivers.pop() {
        clear_queue_slot(rid, false);
        Some(rid)
    } else if let Some(sid) = e.senders.pop() {
        clear_queue_slot(sid, true);
        Some(sid)
    } else { None };
    drop(_l);
    let _ = tid;
    if let Some(w) = woken {
        crate::sched::wake_task(w);
        crate::sched::yield_now();
        true
    } else {
        false
    }
}

/// Multi-word receive: waits for a sender, copies up to `nwords` words into the
/// caller's TCB, returns the first word. `MSG_WORDS` is the max.
pub fn recv_words(tid: usize, idx: u64, nwords: usize) -> u64 {
    if !check_ep_cap(tid, idx, Rights::READ) {
        serial::write_str("[mk]   IPC denied: no RECV cap for ep ");
        serial::write_u32(idx as u32);
        serial::write_str("\n");
        kill_current();
    }
    {
        let _l = crate::sync::sched_lock();
        let e = ep(idx);
        if let Some(sid) = e.senders.pop() {
            // FASTPATH: a sender is already queued; take its message inline.
            clear_queue_slot(sid, true);
            let m = task(sid).msg;
            // Record how many words THIS receiver asked for BEFORE deliver()
            // caps the copy: otherwise the stale msg_nwords from a previous recv
            // (e.g. 1) truncates a multi-word message (e.g. a 4-word fault
            // delivered to a fault-endpoint handler that last received 1 word).
            task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
            deliver(sid, tid, &m);
            // A plain sender is unblocked once its message is accepted. A CALLER
            // (BLK_REPLY) must NOT be woken here: it is waiting for the REPLY, not
            // for its request to be accepted. Waking it would make call_expect
            // return an empty result (the first-calls-return-0 bug).
            if task(sid).blk_kind != BLK_REPLY {
                wake(sid);
            }
            return task(tid).result;
        }
        // No sender waiting: park the receiver, recording how many words it wants.
        task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
        e.receivers.push(tid);
        task_mut(tid).queued_recv_ep = ep_obj_index(idx).map(|i| i as i32).unwrap_or(NO_EP);
        block_current(idx, 2);
    }
    schedule();
    task(tid).result
}

/// The full message received by `tid` (after a `recv_words`) into `out`.
pub fn recv_message(tid: usize, out: &mut Msg) -> usize {
    let t = task(tid);
    let n = t.msg.len;
    for i in 0..n { out.words[i] = t.msg.words[i]; }
    out.len = n;
    out.badge = t.last_badge;
    n
}

/// Non-blocking multi-word receive attempt (seL4-style "poll"). Returns the number
/// of words copied (0 if no sender is currently waiting). Never blocks, so a server
/// can multiplex several endpoints + notifications in one loop.
pub fn try_recv_words(tid: usize, idx: u64, out: &mut Msg, nwords: usize) -> usize {
    if !check_ep_cap(tid, idx, Rights::READ) {
        return 0;
    }
    let _l = crate::sync::sched_lock();
    let e = ep(idx);
    if let Some(sid) = e.senders.pop() {
        clear_queue_slot(sid, true);
        let m = task(sid).msg;
        // Set how many words THIS receiver wants BEFORE deliver() copies — otherwise
        // deliver() caps the copy to a stale msg_nwords (e.g. 1 from a prior recv),
        // truncating a multi-word session request (op, args, buflen) to just op.
        task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
        deliver(sid, tid, &m);
        if task(sid).blk_kind != BLK_REPLY {
            wake(sid);
        }
        let n = task(tid).msg.len.min(nwords).min(MSG_WORDS);
        for i in 0..n { out.words[i] = task(tid).msg.words[i]; }
        out.len = n;
        out.badge = task(tid).last_badge;
        return n;
    }
    0
}

/// seL4-style `Call`: atomically (1) register this task as the sole waiting
/// receiver on `reply_ep`, (2) send `msg` on `send_ep`, (3) block for the reply
/// on `reply_ep`. The server answers with a plain `send(reply_ep, ...)`, which —
/// because we pre-registered — hits the send fastpath and hands the result back
/// directly. This collapses a request+reply (2 syscalls + 2 send/recv + 2
/// scheduler round-trips) into one call and one direct hand-off.
/// Returns the first reply word.
#[allow(dead_code)]
pub fn call(tid: usize, send_ep: u64, reply_ep: u64, msg: Msg) -> u64 {
    call_expect(tid, send_ep, reply_ep, msg, 1)
}

/// Reply to the caller of the last received `Call` via the installed one-shot
/// reply binding. Takes NO endpoint argument: the server cannot choose an
/// arbitrary destination (seL4 reply-capability guarantee — no confused deputy).
/// Consumes the binding (single use). Returns true if a reply binding was present
/// and delivered; false if there was no pending call to reply to.
#[allow(dead_code)]
pub fn reply(tid: usize, word: u64) -> bool {
    reply_msg(tid, Msg::one(word))
}

/// seL4 Reply: reply with a full message (MessageInfo + MRs) to the caller of
/// the last received Call, via the one-shot reply binding. Consumes it.
pub fn reply_msg(tid: usize, msg: Msg) -> bool {
    let mut msg = msg;
    let target: i16;
    {
        let _l = crate::sync::sched_lock();
        let t = task_mut(tid);
        target = t.pending_reply_to;
        let seq = t.pending_reply_seq;
        // Consume the reply capability (one-shot, seL4 tcbReply): a second reply
        // has nowhere to go.
        t.pending_reply_to = -1;
        t.pending_reply_ep = 0;
        t.pending_reply_seq = 0;
        if target < 0 {
            return false;
        }
        if seq != 0 && task(target as usize).call_seq != seq {
            // The caller has moved on (timed out and started a new Call).
            return false;
        }
        // Deliver straight into the waiting caller's reply slot and wake it.
        // The caller is NOT on any endpoint queue (reply-cap model).
        let caller = target as usize;
        msg.badge = 0;
        msg.reply_to = -1;
        deliver(tid, caller, &msg);
        let ct = task_mut(caller);
        if ct.call_server == tid as i16 { ct.call_server = -1; }
        if ct.state == ST_BLOCKED && ct.blk_kind == BLK_REPLY {
            ct.blk_kind = 0;
            ct.faulting = false;
            ct.state = ST_RUNNABLE;
            rq_enqueue_locked(caller);
        }
        // Return any scheduling context donated to this server for the Call.
        let _ = return_donated_sc_locked(tid);
    }
    true
}

/// Reply through a saved one-shot Reply capability object (`reply_obj` is the
/// Reply object id). Validated: the object must target a caller still blocked
/// in BLK_REPLY for the same Call sequence. On success the caller is woken with
/// the reply and the Reply object is consumed (destroyed, revoking its caps).
/// Returns true if the reply was delivered.
#[allow(dead_code)]
pub fn reply_via_obj(tid: usize, reply_obj: u64, word: u64) -> bool {
    reply_via_obj_msg(tid, reply_obj, Msg::one(word))
}

/// seL4 reply via a saved Reply capability with a full message (MessageInfo+MRs).
pub fn reply_via_obj_msg(tid: usize, reply_obj: u64, msg: Msg) -> bool {
    let (caller_i, seq) = match crate::object::reply_obj_info(reply_obj) {
        Some(v) => v,
        None => return false,
    };
    if caller_i < 0 { return false; }
    let caller = caller_i as usize;
    if caller == 0 || caller >= MAX_TASKS { return false; }
    let mut msg = msg;
    {
        let _l = crate::sync::sched_lock();
        let ct = task(caller);
        if ct.call_seq != seq || ct.state != ST_BLOCKED || ct.blk_kind != BLK_REPLY {
            return false;
        }
        msg.badge = 0;
        msg.reply_to = -1;
        deliver(tid, caller, &msg);
        let ct = task_mut(caller);
        if ct.call_server == tid as i16 { ct.call_server = -1; }
        ct.blk_kind = 0;
        ct.faulting = false;
        ct.state = ST_RUNNABLE;
        // The caller is blocked, so enqueueing it for its pinned core is always
        // safe (it will be picked up on that core's next schedule).
        rq_enqueue_locked(caller);
        task_mut(caller).call_server = -1;
        let _ = return_donated_sc_locked(tid);
    }
    // Consume the one-shot Reply object: revoke its caps and free it.
    let _ = crate::object::destroy(reply_obj);
    true
}

/// seL4-style `ReplyRecv`: reply to the caller of the last `Call` (consuming the
/// one-shot binding) AND block waiting for the next message on `recv_ep`, in a
/// single syscall. This is the exact seL4 server fastpath: a request/reply
/// ping-pong costs two syscalls total (client Call, server ReplyRecv), not three.
/// If the caller is still blocked awaiting the reply we hand off to it directly
/// (no extra scheduling round); if a new sender is already queued on `recv_ep` we
/// take it inline and continue without blocking. Returns the first word of the
/// next message (or the reply word only if there is no pending call).
#[allow(dead_code)]
pub fn reply_recv(tid: usize, recv_ep: u64, word: u64, nwords: usize) -> u64 {
    reply_recv_msg(tid, recv_ep, Msg::one(word), nwords)
}

/// seL4 ReplyRecv with a full reply message (MessageInfo + MRs).
pub fn reply_recv_msg(tid: usize, recv_ep: u64, m: Msg, nwords: usize) -> u64 {
    if !check_ep_cap(tid, recv_ep, Rights::READ) {
        serial::write_str("[mk]   ReplyRecv denied: no RECV cap for ep ");
        serial::write_u64(recv_ep);
        serial::write_str("\n");
        kill_current();
    }
    let mut m = m;
    let mut switch = None;
    {
        let _l = crate::sync::sched_lock();
        // 1) Deliver the reply to the caller of the last Call (if any), direct.
        let t = task_mut(tid);
        let target = t.pending_reply_to;
        let rep_ep = t.pending_reply_ep;
        let seq = t.pending_reply_seq;
        t.pending_reply_to = -1;
        t.pending_reply_ep = 0;
        t.pending_reply_seq = 0;
        let mut handoff: Option<usize> = None;
        let _ = rep_ep;
        if target >= 0 && (seq == 0 || task(target as usize).call_seq == seq) {
            let caller = target as usize;
            m.badge = 0;
            m.reply_to = -1;
            deliver(tid, caller, &m);
            let ct = task_mut(caller);
            if ct.call_server == tid as i16 { ct.call_server = -1; }
            if ct.state == ST_BLOCKED && ct.blk_kind == BLK_REPLY {
                ct.blk_kind = 0;
                ct.faulting = false;
                ct.state = ST_RUNNABLE;
                // Direct hand-off is only safe when the caller is pinned to THIS
                // core (then it has already switched out to us, its kctx is
                // saved). A caller pinned to another core may still be running
                // there or racing into switch_to: enqueue it instead and let its
                // own core pick it up, never switch to an unsaved context.
                if ct.pref_cpu as usize == crate::smp::this_cpu() {
                    handoff = Some(caller);
                } else {
                    rq_enqueue_locked(caller);
                }
            }
            let _ = return_donated_sc_locked(tid);
        }
        // 2) Prepare to receive the next request. ALWAYS park ourselves as a
        // receiver on recv_ep (even when we hand off to the caller): the caller's
        // next Call will find us queued and hand straight back. If a sender is
        // already waiting we take it inline and skip the park.
        let mut taken: Option<u64> = None;
        {
            let e = ep(recv_ep);
            if let Some(sid) = e.senders.pop() {
                clear_queue_slot(sid, true);
                let sm = task(sid).msg;
                task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
                deliver(sid, tid, &sm);
                // A Caller (BLK_REPLY) must NOT be woken here: it waits for the
                // REPLY, not for its request to be accepted (same rule as recv_words).
                if task(sid).blk_kind != BLK_REPLY {
                    wake(sid);
                }
                taken = Some(task(tid).result);
            } else {
                task_mut(tid).msg_nwords = nwords.min(MSG_WORDS);
                ep(recv_ep).receivers.push(tid);
                task_mut(tid).queued_recv_ep = ep_obj_index(recv_ep).map(|i| i as i32).unwrap_or(NO_EP);
                block_current(recv_ep, 2);
            }
        }
        if taken.is_none() && handoff.is_some() {
            // Prepare the hand-off to the caller in THIS critical section (one
            // lock acquisition instead of two). We are parked as a receiver and
            // blocked, so keep_prev=false does not re-enqueue us.
            switch = switch_prep_locked(handoff.unwrap(), false);
        } else if taken.is_some() && handoff.is_some() {
            // A different sender was already queued, so we take its message
            // inline and do NOT switch to the replied caller. The caller was
            // removed from the ready queue for the hand-off, so enqueue it now
            // (otherwise the replied task is runnable but never scheduled).
            rq_enqueue_locked(handoff.unwrap());
        }
        if let Some(w) = taken {
            return w; // got the next request inline; continue without switching
        }
    }
    if let Some((old_slot, new_rsp, old_fpu, new_fpu, meta)) = switch {
        // We are parked as a receiver on recv_ep and blocked; run the caller so
        // its Call returns. Its next Call finds us in recv_ep and hands back.
        unsafe { switch_context(old_slot, new_rsp, old_fpu, new_fpu, &meta) };
        return task(tid).result;
    }
    schedule();
    task(tid).result
}

/// Like `call`, but declares how many reply words the caller wants (the reply is
/// truncated to this; use MSG_WORDS for the full multi-word reply).
#[allow(dead_code)]
pub fn call_expect(tid: usize, send_ep: u64, reply_ep: u64, msg: Msg, reply_words: usize) -> u64 {
    call_expect_timeout(tid, send_ep, reply_ep, msg, reply_words, 0)
}

/// Like `call_expect`, but with a timeout in timer ticks (0 = block until the peer
/// replies or dies). On expiry or peer death the Call returns ERR_TIMEOUT /
/// ERR_PEER_DIED.
#[allow(dead_code)]
pub fn call_expect_timeout(
    tid: usize,
    send_ep: u64,
    reply_ep: u64,
    msg: Msg,
    reply_words: usize,
    timeout_ticks: u64,
) -> u64 {
    call_expect_timeout_badged(tid, send_ep, ep_cap_badge(tid, send_ep), reply_ep, msg, reply_words, timeout_ticks)
}

/// seL4 Call with an explicit capability badge (from the endpoint cap slot).
pub fn call_expect_timeout_badged(
    tid: usize,
    send_ep: u64,
    send_badge: u64,
    reply_ep: u64,
    mut msg: Msg,
    reply_words: usize,
    timeout_ticks: u64,
) -> u64 {
    if !check_ep_cap(tid, send_ep, Rights::WRITE) {
        serial::write_str("[mk]   Call denied: missing cap\n");
        kill_current();
    }
    msg.badge = send_badge;
    // Stamp the message with a one-shot REPLY CAPABILITY: the server receiving
    // this message acquires the right to reply to *this* caller for this Call only
    // (seL4 tcbReply model). The caller is NOT queued on the reply endpoint; the
    // reply endpoint serves only as the authorization object for the reply cap.
    msg.reply_to = tid as i16;
    msg.reply_ep = reply_ep;
    let prev_seq = task(tid).call_seq;
    task_mut(tid).call_seq = prev_seq.wrapping_add(1);
    task_mut(tid).call_deadline = if timeout_ticks == 0 {
        0
    } else {
        crate::clock::now() + timeout_ticks
    };
    task_mut(tid).call_server = -1;
    let mut fastpath_to: Option<usize> = None;
    {
        let _l = crate::sync::sched_lock();
        // Mark ourselves blocked-for-reply BEFORE publishing the request to the
        // server (deliver/queue): an SMP peer on another core may receive and
        // SYS_REPLY immediately, and reply() only wakes a caller that is already
        // ST_BLOCKED+BLK_REPLY. Publishing first left a window where the reply
        // was delivered into a RUNNABLE caller that then blocked forever.
        task_mut(tid).msg_nwords = reply_words;
        task_mut(tid).state = ST_BLOCKED;
        task_mut(tid).blk_kind = BLK_REPLY;
        task_mut(tid).blk_ep = reply_ep;
        let e = ep(send_ep);
        if let Some(rid) = e.receivers.pop() {
            clear_queue_slot(rid, false);
            // Server already waiting on the send endpoint: hand it the message
            // (which installs the reply capability on its TCB) and switch to it.
            deliver(tid, rid, &msg);
            task_mut(rid).state = ST_RUNNABLE;
            fastpath_to = Some(rid);
        } else {
            // Server not yet waiting: queue the message and block as a caller
            // (BLK_REPLY, not on any endpoint queue until the server receives it).
            task_mut(tid).msg = msg;
            task_mut(tid).msg_nwords = reply_words;
            e.senders.push(tid);
            task_mut(tid).queued_send_ep = ep_obj_index(send_ep).map(|i| i as i32).unwrap_or(NO_EP);
        }
    }
    if let Some(rid) = fastpath_to {
        switch_to(rid, false); // don't re-enqueue self; we're blocked for reply
    } else {
        schedule();
    }
    task(tid).result
}

/// seL4 NBSend with an explicit capability badge.
pub fn nb_send_badged(tid: usize, idx: u64, badge: u64, msg: Msg) -> bool {
    if !check_ep_cap(tid, idx, Rights::WRITE) { return false; }
    let mut msg = msg;
    msg.badge = badge;
    let _l = crate::sync::sched_lock();
    let e = ep(idx);
    if let Some(rid) = e.receivers.pop() {
        clear_queue_slot(rid, false);
        deliver(tid, rid, &msg);
        task_mut(rid).state = ST_RUNNABLE;
        rq_enqueue_locked(rid);
        return true;
    }
    false
}

/// Signal notification `id`: wake the waiter if any. Returns true if consumed a
/// waiting task.
pub fn notify(id: u64) -> bool {
    notify_bits_badged(id, 1, 0)
}
/// Signal notification `id` with `bits`; wake a waiter if any. Returns true if a
/// waiter was woken.
/// Signal notification `id` with `bits` and an explicit capability badge; the
/// badge is OR-accumulated on the Notification and returned by the next Wait.
pub fn notify_bits_badged(id: u64, bits: u64, badge: u64) -> bool {
    let _l = crate::sync::SCHED.lock();
    match crate::object::notify_bits_badged(id, bits, badge) {
        Some(w) => {
            let t = task_mut(w);
            if t.state == ST_BLOCKED {
                t.state = ST_RUNNABLE;
                rq_enqueue_locked(w);
            }
            true
        }
        None => false,
    }
}

/// Wake a task whose Notification was destroyed (seL4: deleting a Notification
/// aborts the blocked waiter with ERR_REVOKED). Caller may hold BKL
/// (object::destroy) — takes SCHED lock.
pub fn abort_notification_waiter(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_BLOCKED && t.blk_kind == BLK_NOTIFY {
        t.blk_kind = 0;
        t.result = ERR_REVOKED;
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
    }
}

/// Block until notification `id` is signaled. Returns after waking. If the
/// Notification object was destroyed while we waited, returns ERR_REVOKED
/// (seL4 abort semantics).
/// Block until notification `id` is signaled; returns (pending bits, badge).
/// seL4 Notification badge: the badge OR-accumulated from the signalling caps
/// is delivered together with the pending word.
pub fn wait_notification_badged(id: u64) -> (u64, u64) {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        match crate::object::wait_or_consume_badged(id, me as i16) {
            Some((bits, badge)) if bits != 0 => return (bits, badge),
            // Not a live Notification: behave as abort (ERR_REVOKED).
            None => return (ERR_REVOKED, 0),
            // Registered as the waiter atomically with the pending check.
            Some(_) => {}
        }
        let t = task_mut(me);
        t.blk_kind = BLK_NOTIFY;
        t.state = ST_BLOCKED;
    }
    let me = cur();
    schedule();
    // On wake, clear any still-registered waiter (spurious/abort wake) and
    // atomically take the accumulated pending bits; if the object is gone
    // (destroyed while we were blocked) report the abort as ERR_REVOKED.
    let _l = crate::sync::SCHED.lock();
    crate::object::clear_waiter_if(id, me as i16);
    match crate::object::try_consume_badged(id) {
        Some((bits, badge)) if bits != 0 || badge != 0 => (bits, badge),
        Some(_) => (0, 0),
        None => (ERR_REVOKED, 0),
    }
}

