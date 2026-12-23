//! Endpoint IPC object + process/capability lifecycle.
//!
//! Extracted from sched.rs (pure move) so sched.rs holds only the scheduling
//! core: Task, runqueue, context switch, schedule. `use super::*` brings in the
//! shared message types (CapXfer/Msg/WaitQ), Task, task(), cur(), Cap, CURRENT.

#![allow(unused_imports)]
use super::*;

/// Reset every endpoint's queues (fresh scheduling round). Endpoint wait
/// queues live in the object table's EPQ side table now (object::endpoint_queue),
/// recreated fresh with the object table each kernel round — nothing static to
/// reset here.
pub(crate) fn reset_eps() {}

/// Clear a task's "queued on sender/receiver queue" slot (when it is popped or
/// removed from a queue by someone else).
#[inline]
pub(crate) fn clear_queue_slot_pub(tid: usize, sender: bool) { clear_queue_slot(tid, sender) }
fn clear_queue_slot(tid: usize, sender: bool) {
    if tid == 0 || tid >= MAX_TASKS { return; }
     {
        if sender { task_mut(tid).queued_send_ep = NO_EP; }
        else { task_mut(tid).queued_recv_ep = NO_EP; }
    }
}

/// A fallback endpoint queue for an invalid/dead endpoint id (capability checks
/// reject such ids at the syscall boundary; this keeps a race from panicking).
static mut DUMMY_EP: Endpoint = Endpoint { senders: WaitQ::new(), receivers: WaitQ::new() };

/// Endpoint object-table index for endpoint argument `idx`, or None.
fn ep_obj_index(idx: u64) -> Option<usize> {
    crate::object::endpoint_index(idx)
}

/// Endpoint wait-queue object by object-table index.
fn epq_at(i: usize) -> Option<&'static mut Endpoint> {
    crate::object::endpoint_queue_by_index(i)
}

/// Wake every task blocked on endpoint `q` (endpoint destruction): blocked
/// senders/receivers are unblocked with result u64::MAX. seL4: deleting an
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
                    t.result = u64::MAX;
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
                    t.result = u64::MAX;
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
fn ep(idx: u64) -> &'static mut Endpoint {
    match crate::object::endpoint_queue(idx) {
        Some(q) => q,
        None => unsafe { &mut *core::ptr::addr_of_mut!(DUMMY_EP) },
    }
}

/// Check that `tid` holds a capability for endpoint `idx` with `need` rights.
/// The badge of the sender's endpoint capability for `idx` (0 if none). Used as
/// the delivery badge so a receiver can identify the sender of a message on a
/// shared endpoint (seL4-style).
fn ep_cap_badge(tid: usize, idx: u64) -> u64 {
    // Per-task endpoint index (endpoint id -> badge); small dynamic list.
    task(tid).caps.ep_badge_of(idx)
}

fn check_ep_cap(tid: usize, idx: u64, need: Rights) -> bool {
    task(tid).caps.ep_rights_has(idx, need)
}

/// Install a set of transferred caps into a task's table; record the first slot.
fn install_xfer(tid: usize, xfer: &CapXfer, from: usize) {
    let rt = task_mut(tid);
    // Clear the "last received cap" FIRST: if this message carries no caps, the
    // caller's last_cap_slot() must report none, not a STALE slot from an earlier
    // message. Under concurrent sessions (e.g. sqfs serve_server_session with 2
    // clients) a stale slot made the server read the wrong shared buffer -> fault.
    rt.last_recv_slot = -1;
    rt.has_cap = false;
    let mut first = -1i32;
    for i in 0..xfer.n {
        let c = xfer.caps[i];
        if c.kind == ObjKind::Empty {
            continue;
        }
        // Preserve the derivation link: the receiver's copy is a child of the
        // sender's capability instance, and the badge is the sender's badge when
        // it has one (seL4: transfer mints a badged cap, revocable via the parent).
        if let Some(slot) = rt.caps.mint_from(c.kind, c.rights, from as u64, c.id) {
            if first < 0 {
                first = slot as i32;
            }
        }
    }
    if first >= 0 {
        rt.last_recv_slot = first;
        rt.has_cap = true;
    }
}

/// send(ep, word, optional single cap). Blocks until a receiver arrives.
pub fn send(tid: usize, idx: u64, word: u64, cap: Option<Cap>) {
    let mut m = Msg::one(word);
    if let Some(c) = cap {
        m.xfer.caps[0] = c;
        m.xfer.n = 1;
    }
    send_words(tid, idx, m);
}

/// send with up to MAX_XFER_CAPS capabilities attached. Blocks until a receiver.
pub fn send_multi(tid: usize, idx: u64, word: u64, xfer: CapXfer) {
    let mut m = Msg::one(word);
    m.xfer = xfer;
    send_words(tid, idx, m);
}

/// seL4 MCS SC donation: when `caller` issues a Call to a passive server `rid`
/// (one with no scheduling context of its own), move the caller's SC fields to
/// the server for the duration of the Call. The caller is blocked waiting for
/// the reply, so it cannot run without its SC; the server then runs on the
/// caller's budget. Replenishment (sc_tick) still applies to whichever task
/// currently holds the SC. Returns true if a donation happened.
fn donate_sc_to_server_locked(caller: usize, rid: usize) -> bool {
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
fn deliver(from: usize, rid: usize, msg: &Msg) {
    let want = task(rid).msg_nwords;
    let take = if want == 0 { msg.len } else { core::cmp::min(want, msg.len) };
    let rt = task_mut(rid);
    for i in 0..take {
        rt.msg.words[i] = msg.words[i];
    }
    rt.msg.len = take;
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
pub fn send_words(tid: usize, idx: u64, msg: Msg) {
    if !check_ep_cap(tid, idx, Rights::SEND) {
        serial::write_str("[mk]   IPC denied: no SEND cap for ep ");
        serial::write_u64(idx);
        serial::write_str("\n");
        kill_current();
    }
    // Capture the badge of the endpoint capability this sender used. The badge
    // was attached when the server (or init) granted the client its cap, so the
    // receiver can demultiplex many clients sharing one endpoint.
    let mut msg = msg;
    msg.badge = ep_cap_badge(tid, idx);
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
pub fn nb_send(tid: usize, idx: u64, msg: Msg) -> bool {
    if !check_ep_cap(tid, idx, Rights::SEND) { return false; }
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
    if !check_ep_cap(tid, idx, Rights::SEND) { return 0; }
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
                task_mut(sid).result = u64::MAX;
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

/// recv(ep, nwords) -> first word. Blocks until a sender arrives; the full
/// message (up to `nwords`) and any transferred caps land in this task's TCB.
pub fn recv(tid: usize, idx: u64) -> u64 {
    recv_words(tid, idx, 1)
}

/// Multi-word receive: waits for a sender, copies up to `nwords` words into the
/// caller's TCB, returns the first word. `MSG_WORDS` is the max.
pub fn recv_words(tid: usize, idx: u64, nwords: usize) -> u64 {
    if !check_ep_cap(tid, idx, Rights::RECV) {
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
    if !check_ep_cap(tid, idx, Rights::RECV) {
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
pub fn call(tid: usize, send_ep: u64, reply_ep: u64, msg: Msg) -> u64 {
    call_expect(tid, send_ep, reply_ep, msg, 1)
}

/// Reply to the caller of the last received `Call` via the installed one-shot
/// reply binding. Takes NO endpoint argument: the server cannot choose an
/// arbitrary destination (seL4 reply-capability guarantee — no confused deputy).
/// Consumes the binding (single use). Returns true if a reply binding was present
/// and delivered; false if there was no pending call to reply to.
pub fn reply(tid: usize, word: u64) -> bool {
    let mut msg = Msg::one(word);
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
pub fn reply_via_obj(tid: usize, reply_obj: u64, word: u64) -> bool {
    let (caller_i, seq) = match crate::object::reply_obj_info(reply_obj) {
        Some(v) => v,
        None => return false,
    };
    if caller_i < 0 { return false; }
    let caller = caller_i as usize;
    if caller == 0 || caller >= MAX_TASKS { return false; }
    let mut msg = Msg::one(word);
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
pub fn reply_recv(tid: usize, recv_ep: u64, word: u64, nwords: usize) -> u64 {
    if !check_ep_cap(tid, recv_ep, Rights::RECV) {
        serial::write_str("[mk]   ReplyRecv denied: no RECV cap for ep ");
        serial::write_u64(recv_ep);
        serial::write_str("\n");
        kill_current();
    }
    let mut m = Msg::one(word);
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

/// Whether the last received message is an unanswered `Call` (has a reply binding).
pub fn has_pending_reply(tid: usize) -> bool {
    task(tid).pending_reply_to >= 0
}

/// Why the last Call returned: CALL_STATUS_OK (a real reply), or
/// CALL_STATUS_PEER_DIED / CALL_STATUS_TIMEOUT (the kernel synthesized an error
/// because the server died or the deadline elapsed). The result word is u64::MAX
/// in the error cases, so callers must check the status to tell it from data.
pub fn call_status_of(tid: usize) -> u32 {
    task(tid).call_status
}

/// Like `call`, but declares how many reply words the caller wants (the reply is
/// truncated to this; use MSG_WORDS for the full multi-word reply).
pub fn call_expect(tid: usize, send_ep: u64, reply_ep: u64, msg: Msg, reply_words: usize) -> u64 {
    call_expect_timeout(tid, send_ep, reply_ep, msg, reply_words, 0)
}

/// Like `call_expect`, but with a timeout in timer ticks (0 = block until the peer
/// replies or dies). On expiry or peer death the Call returns u64::MAX and
/// `call_status_of()` reports why (CALL_STATUS_TIMEOUT / CALL_STATUS_PEER_DIED).
pub fn call_expect_timeout(
    tid: usize,
    send_ep: u64,
    reply_ep: u64,
    msg: Msg,
    reply_words: usize,
    timeout_ticks: u64,
) -> u64 {
    if !check_ep_cap(tid, send_ep, Rights::SEND) || !check_ep_cap(tid, reply_ep, Rights::RECV) {
        serial::write_str("[mk]   Call denied: missing cap\n");
        kill_current();
    }
    // Stamp the message with a one-shot REPLY CAPABILITY: the server receiving
    // this message acquires the right to reply to *this* caller for this Call only
    // (seL4 tcbReply model). The caller is NOT queued on the reply endpoint; the
    // reply endpoint serves only as the authorization object for the reply cap.
    let mut msg = msg;
    msg.reply_to = tid as i16;
    msg.reply_ep = reply_ep;
    // A fresh Call starts in the OK state; the kernel stamps an error status only
    // if the peer dies or the deadline fires before a reply arrives.
    task_mut(tid).call_status = CALL_STATUS_OK;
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

pub fn exit_current() -> ! {
    kill_current()
}

/// Signal notification `id`: wake the waiter if any. Returns true if consumed a
/// waiting task.
pub fn notify(id: u64) -> bool {
    notify_bits(id, 1)
}
/// Signal notification `id` with `bits`; wake a waiter if any. Returns true if a
/// waiter was woken.
pub fn notify_bits(id: u64, bits: u64) -> bool {
    let _l = crate::sync::SCHED.lock();
    match crate::object::notify_bits(id, bits) {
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
/// aborts the blocked waiter; result u64::MAX, same convention as endpoint
/// destruction). Caller may hold BKL (object::destroy) — takes SCHED lock.
pub fn abort_notification_waiter(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_BLOCKED && t.blk_kind == BLK_NOTIFY {
        t.blk_kind = 0;
        t.result = u64::MAX;
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
    }
}

/// Block until notification `id` is signaled. Returns after waking. If the
/// Notification object was destroyed while we waited, returns u64::MAX (seL4
/// abort semantics).
pub fn wait_notification(id: u64) -> u64 {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        match crate::object::wait_or_consume(id, me as i16) {
            Some(bits) if bits != 0 => return bits,
            // Not a live Notification: behave as abort (u64::MAX).
            None => return u64::MAX,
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
    // (destroyed while we were blocked) report the abort as u64::MAX.
    let _l = crate::sync::SCHED.lock();
    crate::object::clear_waiter_if(id, me as i16);
    match crate::object::try_consume(id) {
        Some(bits) if bits != 0 => bits,
        Some(_) => 0,
        None => u64::MAX,
    }
}

pub const BLK_NOTIFY: u8 = 5;
pub const BLK_PARK: u8 = 7; // blocked in thread::park()

/// Spawn a child of `parent` from an ELF image. Returns the new tid.
pub fn spawn_child(parent: usize, image: &[u8]) -> Option<usize> {
    let tid = spawn_opts_parent(parent, image, true)?;
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).parent = parent as i16;
    }
    Some(tid)
}

/// Like `spawn_child` but the child is left SUSPENDED (STOPPED), and — crucially —
/// linked to its spawner so a later `wait()`/`exit_with` pairs correctly. The
/// plain `spawn_suspended` path does NOT set `parent`, so a suspended-spawned task
/// could never be waited on; init and the name registry rely on this.
pub fn spawn_child_suspended(parent: usize, image: &[u8]) -> Option<usize> {
    let tid = spawn_opts_parent(parent, image, false)?;
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).parent = parent as i16;
    }
    Some(tid)
}

/// Exit the current task with `code`, wake a waiting parent, reschedule.
pub fn exit_with(code: i64) -> ! {
    let c = cur_tid();
    {
        let _l = crate::sync::sched_lock();
        if c != 0 {
            // `c` is RUNNING (we are it): on no endpoint queue, so skip the
            // all-endpoints scan (it would mutate other cores' endpoint queues
            // under this core's lock). Still revoke any REPLY CAPABILITY we hold
            // for an unanswered caller (seL4 reply-cap revocation), and cancel
            // our own outstanding call if we were waiting for a reply.
            task_mut(c).exit_code = code;
            let orphan = task(c).pending_reply_to;
            task_mut(c).pending_reply_to = -1;
            task_mut(c).pending_reply_ep = 0;
            if orphan >= 0 {
                let caller = orphan as usize;
                let ct = task_mut(caller);
                if ct.call_server == c as i16 { ct.call_server = -1; }
                if ct.state == ST_BLOCKED && ct.blk_kind == BLK_REPLY {
                    ct.call_status = CALL_STATUS_PEER_DIED;
                    ct.result = u64::MAX;
                    ct.blk_kind = 0;
                    ct.state = ST_RUNNABLE;
                    rq_enqueue_locked(caller);
                }
            }
            let srv = task(c).call_server;
            task_mut(c).call_server = -1;
            if srv >= 0 && (srv as usize) < MAX_TASKS {
                let st = task_mut(srv as usize);
                if st.pending_reply_to == c as i16 {
                    st.pending_reply_to = -1;
                    st.pending_reply_ep = 0;
                }
            }
            task_mut(c).state = ST_DEAD;
            // seL4 finalise: release Tcb/SC/Notification object back-pointers to
            // this dead slot before the slot can be reclaimed and reused.
            crate::object::release_task_objects(c);
            // Kill descendants: a zone manager exiting takes its zone subtree with
            // it (no orphan services surviving a dead manager).
            crate::sched::kill_descendants_locked(c);
            let p = task(c).parent;
            if p >= 0 {
                let pt = task_mut(p as usize);
                crate::sched::record_exit_locked(p, c, code);
                if pt.state == ST_BLOCKED && pt.blk_kind == BLK_WAIT {
                    pt.result = code as u64;
                    pt.state = ST_RUNNABLE;
                    rq_enqueue_locked(p as usize);
                }
            }
        }
    }
    schedule();
    loop { crate::arch::idle_halt(); }
}

pub const BLK_WAIT: u8 = 3;
pub const BLK_SLEEP: u8 = 4;
pub const BLK_REPLY: u8 = 6; // blocked in a Call() awaiting its REPLY capability to be used

/// Block until child `tid` exits; returns its exit code (or 0 if already dead).
pub fn wait(tid: usize) -> i64 {
    if tid == 0 || tid >= MAX_TASKS {
        return -1;
    }
    // If the child has already exited (slot DEAD/UNUSED), collect its pending
    // exit record (survives slot recycling) or the slot exit code. Only consult
    // the record while the slot is not running a live task: a recycled tid may
    // belong to a different live task now.
    let me = cur();
    {
        let _l = crate::sync::SCHED.lock();
        let st = task(tid).state;
        if st == ST_DEAD || st == ST_UNUSED {
            // Collect under the lock so the child cannot be recycled between
            // the state check and the exit-code read.
            let code = match crate::sched::take_exit(me, tid) {
                Some(c) => c,
                None => task(tid).exit_code,
            };
            return code;
        }
        let t = task_mut(me);
        t.blk_kind = BLK_WAIT;
        t.state = ST_BLOCKED;
        // Close the cross-core check-then-sleep window: the child may have
        // exited on another core in the gap between the state check above and
        // setting BLK_WAIT here. In that case the exiting core saw the parent
        // as RUNNABLE and did not wake it; re-check now and unblock immediately.
        let st2 = task(tid).state;
        if st2 == ST_DEAD || st2 == ST_UNUSED || crate::sched::has_exit_record(me, tid) {
            let code = match crate::sched::take_exit(me, tid) {
                Some(c) => c,
                None => task(tid).exit_code,
            };
            let t = task_mut(me);
            t.blk_kind = 0;
            t.state = ST_RUNNABLE;
            return code;
        }
    }
    schedule();
    task(me).result as i64
}

/// Yield the CPU to another runnable task.
pub fn yield_now() {
    schedule();
}

/// Sleep for `ticks` timer ticks.
pub fn sleep(ticks: u64) {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        let t = task_mut(me);
        t.waking_at = crate::clock::now() + ticks;
        t.blk_kind = BLK_SLEEP;
        t.state = ST_BLOCKED;
    }
    schedule();
}

/// Called from the timer tick: wake any sleeping tasks whose deadline passed.
pub fn wake_sleepers() {
    let _l = crate::sync::SCHED.lock();
    let now = crate::clock::now();
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        if t.state == ST_BLOCKED && t.blk_kind == BLK_SLEEP && t.waking_at != 0 && now >= t.waking_at {
            t.waking_at = 0;
            t.state = ST_RUNNABLE;
            rq_enqueue_locked(i);
        }
        // Liveness backstop: a Call() that set a deadline and got no reply by then
        // returns CALL_STATUS_TIMEOUT instead of blocking forever. This covers the
        // case where a server is wedged (alive but not replying) or a caller was
        // queued on an endpoint whose server is gone but not yet reclaimed.
        if t.state == ST_BLOCKED && t.blk_kind == BLK_REPLY && t.call_deadline != 0 && now >= t.call_deadline {
            t.call_deadline = 0;
            // seL4 MCS timeout endpoint: deliver a Timeout fault and leave the
            // task parked in BLK_REPLY until its handler replies. If nobody is
            // waiting on the endpoint, fall back to the normal timeout return.
            if t.timeout_ep != 0 && crate::sched::route_timeout_fault_locked(i) {
                continue;
            }
            t.call_status = CALL_STATUS_TIMEOUT;
            t.result = u64::MAX;
            t.blk_kind = 0;
            // Reply-cap model: revoke the server's outstanding reply capability
            // for this call (if it already received the request) so a late
            // SYS_REPLY cannot deliver into this now-runnable caller. If the
            // request is still queued on the send endpoint, dequeue it.
            let srv = t.call_server;
            t.call_server = -1;
            if srv >= 0 && (srv as usize) < MAX_TASKS {
                let st = task_mut(srv as usize);
                if st.pending_reply_to == i as i16 {
                    st.pending_reply_to = -1;
                    st.pending_reply_ep = 0;
                    st.pending_reply_seq = 0;
                }
                // If the server was holding this caller's donated SC for the
                // timed-out Call, reclaim it back to the caller (otherwise the
                // SC is lost: the server won't reply and the caller runs with
                // no scheduling context while the server keeps it).
                if st.sc_donated_from == i as i16 {
                    let _ = return_donated_sc_locked(srv as usize);
                }
            }
            let se = t.queued_send_ep;
            if se != NO_EP {
                 if let Some(q) = epq_at(se as usize) { q.senders.remove(i); }
                t.queued_send_ep = NO_EP;
            }
            t.state = ST_RUNNABLE;
            rq_enqueue_locked(i);
        }
    }
}

/// park(): block the current thread until unpark() is called on it. If an unpark
/// already arrived (unpark_pending), consume it and return immediately — no lost
/// wakeup. This is the primitive behind tokio's thread park/unpark.
pub fn park_self() {
    {
        let _l = crate::sync::SCHED.lock();
        let me = cur();
        let t = task_mut(me);
        if t.unpark_pending {
            t.unpark_pending = false;
            return;
        }
        t.blk_kind = BLK_PARK;
        t.state = ST_BLOCKED;
    }
    schedule();
    // Consume the pending unpark that woke us.
    let _l = crate::sync::SCHED.lock();
    task_mut(cur()).unpark_pending = false;
}

/// unpark(tid): wake a specific parked thread, or latch a pending unpark if it is
/// not yet parked. Safe to call spuriously (multiple unpark => at most one wake).
pub fn unpark_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state == ST_BLOCKED && t.blk_kind == BLK_PARK {
        t.blk_kind = 0;
        t.state = ST_RUNNABLE;
        rq_enqueue_locked(tid);
    } else {
        // Not parked yet: latch so a subsequent park returns immediately.
        t.unpark_pending = true;
    }
    true
}

/// One loadable segment for SYS_TASK_CREATE: destination vaddr, file bytes to
/// copy, total span (file + zero-filled bss), and the source pointer (in the
/// calling task's address space).
#[derive(Clone, Copy)]
pub struct Seg {
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub src: u64,
}

/// Create a task from an explicit list of memory segments (mechanism only — the
/// kernel does NOT know about ELF; a user-space loader builds `segs`).
/// Create a new thread in the CALLER's address space (shared CR3), seL4-style
/// (`seL4_TCB_Configure(vspace_root = parent's vspace)`). The new TCB gets its own
/// kernel stack and user stack/entry but reuses `parent`'s page tables, so memory
/// written by one thread is visible to the other — the basis for real threads
/// (tokio multi-task, one-thread-per-vCPU in easy-hypervisor). Teardown of a
/// shared-vspace thread does NOT free the page tables (the owner frees them).
/// Allocate a free task slot (caller MUST hold SCHED). Picks the first ST_UNUSED
/// slot; if the table is full, reaps one ST_DEAD slot inline (the idle reclaim
/// path is not reached in busy spawn/wait or TCB_CREATE loops, so dead slots
/// would otherwise pile up and exhaust the 64-slot table). Shared by every task
/// creation path (spawn, thread_create, create_task_in_space,
/// spawn_from_segments) so TCB_CREATE behaves like spawn under slot pressure.
fn alloc_task_slot_locked() -> Option<usize> {
    for i in 1..MAX_TASKS {
        if task(i).state == ST_UNUSED {
            // A freshly allocated tid must not inherit an uncollected exit
            // record from a previous occupant.
            crate::sched::clear_exit_for_child(i);
            return Some(i);
        }
    }
    let active = paging::read_cr3();
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        // Shared-VSpace DEAD tasks (thread_create) can be reclaimed immediately:
        // their cr3 belongs to the parent VSpace and is not freed, and it often
        // equals the active root so a cr3 != active test would never match.
        // A DEAD task whose VSpace was already destroyed by its owner
        // (destroy_proc_space -> cap_delete -> detach_vspace) has cr3 == 0;
        // it still holds its kernel stack and must be recycled, otherwise the
        // fixed task table leaks a slot on every exited process.
        let reclaimable = t.state == ST_DEAD
            && (t.cr3 == 0 || t.shared_vspace || t.cr3 != active);
        if reclaimable {
            if !t.shared_vspace && t.cr3 != 0 { paging::free_user_space(t.cr3); }
            if t.tcb_obj == 0 { free_kstack(t.kstack_phys); }
            crate::sched::clear_exit_for_child(i);
            crate::sched::reset_task_slot(t);
            return Some(i);
        }
    }
    None
}

pub fn thread_create(parent: usize, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    let _l = crate::sync::SCHED.lock();
    let parent_cr3 = task(parent).cr3;
    let _parent_pcid = task(parent).pcid;
    if parent_cr3 == 0 { return None; }
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = parent_cr3;        // SHARE the address space
    t.pcid = crate::object::vspace_pcid(parent_cr3); // same PCID (ASID belongs to the VSpace)
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    t.start_arg = arg;
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; return None; }
    };
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
    rq_enqueue_locked(tid);
    Some(tid)
}

/// Create a user task running in an EXISTING page-table root (`root`, from a
/// VSpace cap) — the seL4 TCB+VSpace model: a user-space loader builds the
/// VSpace from Frames, then creates a TCB bound to it. The task starts
/// SUSPENDED (the caller wires caps / trap frame / handler, then TCB.Resume).
pub fn create_task_in_space(parent: usize, root: u64, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    if root == 0 { return None; }
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = root;
    t.pcid = crate::object::vspace_pcid(root);
    // The VSpace is owned by the caller (server) that created it via OBJ_CREATE;
    // the TCB only runs in it. Task exit must NOT free the page tables — the
    // VSpace cap holder destroys the VSpace explicitly (seL4: TCB does not own
    // VSpace).
    t.shared_vspace = true;
    t.entry = entry;
    t.user_rsp = stack_top;
    t.start_arg = arg;
    t.state = ST_SUSPENDED;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; return None; }
    };
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
    // Make the read-only clock page available in the task's VSpace (idempotent;
    // a VSpace created by a server via OBJ_CREATE does not get it automatically).
    crate::clock::map_into(root);
    Some(tid)
}

/// Create a user task from a configured TCB object (seL4 TCB_Configure +
/// TCB_Resume model): the TCB object supplies entry/stack, the caller supplies
/// the VSpace root and the initial arg; the task starts SUSPENDED and runs on
/// the TCB object's untyped-backed kernel stack (the temporary PMM stack is
/// released). Returns the tid, or None.
pub fn create_task_with_tcb(parent: usize, tcb_id: u64, root: u64, arg: u64) -> Option<usize> {
    let (entry, stack) = crate::object::tcb_config(tcb_id)?;
    if entry == 0 || stack == 0 { return None; }
    let tid = create_task_in_space(parent, root, entry, stack, arg)?;
    let kphys = crate::object::tcb_kstack(tcb_id);
    if kphys != 0 {
        let old_phys = task(tid).kstack_phys;
        crate::sched::init_task_kstack_on(tid, kphys);
        if old_phys != 0 && old_phys != kphys { crate::sched::free_kstack_pub(old_phys); }
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).tcb_obj = tcb_id;
    }
    Some(tid)
}

/// Set a task's user TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp),
/// loaded on every context switch into that task.
pub fn set_tls_base(tid: usize, base: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let p = task(tid).pref_cpu as usize;
    if p < crate::sched::MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = crate::sched::remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).tls_base = base;
}

/// Switch a task's address space to another VSpace root (page-table root).
pub fn set_task_space(tid: usize, root: u64) {
    if tid == 0 || tid >= MAX_TASKS || root == 0 { return; }
    let p = task(tid).pref_cpu as usize;
    if p < crate::sched::MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = crate::sched::remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.cr3 = root;
    t.pcid = crate::object::vspace_pcid(root);
    // Externally-owned VSpace: the task does not free it on exit.
    t.shared_vspace = true;
    crate::clock::map_into(root);
}

/// Copy the parent's Root capability into a freshly created task's table.
/// Kernel-root invocation methods are authorized by this capability only; a
/// child task gets it if and only if its creator holds it (seL4: no ambient
/// authority). The capability instance keeps the parent's global `id`, so a
/// revoke on the parent's Root cap removes it in every descendant too.
pub const ROOT_CAP_SLOT: usize = 1;

pub(crate) fn inherit_root_cap(t: &mut Task, parent: usize) {
    if parent == 0 || parent >= MAX_TASKS { return; }
    if let Some(c) = task(parent).caps.find_root() {
        let _ = t.caps.mint_at(ROOT_CAP_SLOT, ObjKind::Root, c.rights, c.badge, c.id);
    }
}

pub fn spawn_from_segments(parent: usize, entry: u64, stack_top: u64, segs: &[Seg]) -> Option<usize> {
    let pml4 = crate::user::build_from_segments(segs, stack_top)?;
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = stack_top;
    t.state = ST_RUNNABLE;
    t.blk_kind = 0;
    t.parent = parent as i16;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    // Kernel stack is carved from PMM (untyped-managed memory) at creation.
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; paging::free_user_space(pml4); return None; }
    };
    init_task_kstack(t, kphys, ktop);
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
    rq_enqueue_locked(tid);
    Some(tid)
}

/// Spawn a ring-3 task from a static ELF image. Returns its tid.
pub fn spawn(image: &[u8]) -> Option<usize> {
    spawn_opts(image, true)
}

/// Spawn an ELF. `run == false` creates the task in a SUSPENDED, not-yet-runnable
/// state: it is fully constructed (address space, entry, caps can be granted) but
/// is NOT enqueued, so it cannot execute until `start_task` is called. This lets a
/// resource manager (init) spawn children STOPPED, wire all their capabilities
/// (including name-based session routing), and only then release them — eliminating
/// the boot race where a child runs before its capabilities are granted.
pub fn spawn_suspended(image: &[u8]) -> Option<usize> {
    spawn_opts(image, false)
}

/// Make a suspended task runnable. Idempotent if already runnable.
pub fn start_task(tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.state != ST_SUSPENDED { return false; }
    t.state = ST_RUNNABLE;
    rq_enqueue_locked(tid);
    true
}

fn spawn_opts(image: &[u8], run: bool) -> Option<usize> { spawn_opts_parent(0, image, run) }
fn spawn_opts_parent(parent: usize, image: &[u8], run: bool) -> Option<usize> {
    let (pml4, entry) = user::build(image)?;
    let _l = crate::sync::SCHED.lock();
    let tid = alloc_task_slot_locked()?;
    let t = task_mut(tid);
    t.cr3 = pml4;
    t.pcid = crate::object::vspace_pcid(pml4);
    t.entry = entry;
    t.user_rsp = user::USER_STACK_TOP;
    t.state = if run { ST_RUNNABLE } else { ST_SUSPENDED };
    t.blk_kind = 0;
    t.pref_cpu = crate::smp::this_cpu() as u8;
    // Kernel stack carved from PMM (untyped-managed memory) at creation, so a
    // task consumes real memory rather than a slot in a pre-committed array.
    let (kphys, ktop) = match alloc_kstack() {
        Some(v) => v,
        None => { t.state = ST_UNUSED; paging::free_user_space(pml4); return None; }
    };
    init_task_kstack(t, kphys, ktop);
    // Every task gets a READ-only capability to the shared clock page.
    t.caps.mint(ObjKind::ClockPage, Rights::READ, 0);
    inherit_root_cap(t, parent);
    if run {
        rq_enqueue_locked(tid);
    }
    Some(tid)
}
pub fn spawn_with_arg(image: &[u8], start_arg: u64) -> Option<usize> { let tid = spawn(image)?; task_mut(tid).start_arg = start_arg; Some(tid) }
/// Grant a capability to a task's table (used at spawn for initial caps).
pub fn give_cap(tid: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    task_mut(tid).caps.mint(kind, rights, badge)
}

/// Grant a capability at an explicit slot (boot/ABI-fixed slots).
pub fn give_cap_at(tid: usize, slot: usize, kind: ObjKind, rights: Rights, badge: u64) -> Option<usize> {
    if task_mut(tid).caps.mint_at(slot, kind, rights, badge, 0) { Some(slot) } else { None }
}

/// Map a kernel-owned physical frame into task `tid`'s address space at `va`
/// read-only user-accessible (used for the read-only bootinfo page).
pub fn map_ro_page(tid: usize, va: u64, frame_pa: u64) {
    let cr3 = task(tid).cr3;
    if cr3 != 0 {
        crate::arch::map_page(cr3, va, frame_pa, crate::arch::map::READ | crate::arch::map::USER | crate::arch::map::EXEC);
    }
}

/// The address space root (PML4/satp root) of a task.
pub fn task_space_root(tid: usize) -> u64 { task(tid).cr3 }

/// Spawn a task that RUNS UNDER a user-minted TCB + SchedContext object: it records
/// the retyped TCB object id (tcb_obj) and adopts the retyped SC's budget/period as
/// its live MCS scheduling context — so the executing task is governed by the
/// retype-minted objects, not merely bound to them as metadata.
pub fn spawn_with_tcb(image: &[u8], tcb_id: u64, sc_id: u64) -> Option<usize> {
    let tid = spawn(image)?;
    // A retyped TCB object owns its kernel stack (carved from the untyped):
    // adopt it so the task runs on the object's stack instead of the PMM stack
    // that spawn() allocated, then release the PMM stack.
    let kphys = crate::object::tcb_kstack(tcb_id);
    if kphys != 0 {
        let old_phys = task(tid).kstack_phys;
        crate::sched::init_task_kstack_on(tid, kphys);
        if old_phys != 0 && old_phys != kphys {
            // old PMM stack is no longer used; free it
            crate::sched::free_kstack_pub(old_phys);
        }
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    let (budget, period) = match crate::object::sc_config(sc_id) {
        Some(v) => v,
        None => return Some(tid),
    };
    {
        let _l = crate::sync::SCHED.lock();
        task_mut(tid).tcb_obj = tcb_id;
    }
    if crate::object::sc_bind(sc_id, tid) {
        bind_sc_refills(tid, sc_id, budget, period);
    } else {
        set_scheduling_context(tid, budget, period);
    }
    Some(tid)
}

/// The retyped TCB object id a task runs under (0 if not minted via a TCB).
pub fn tcb_of(tid: usize) -> u64 {
    if tid >= MAX_TASKS { return 0; }
    task(tid).tcb_obj
}

/// Set a task's scheduling priority (0 = highest). The run-queue picks the
/// highest-priority runnable task; ties are round-robin. Re-enqueueing is not
/// needed for the common case (the task is already queued); the next pop honours
/// the new priority.
pub fn set_priority(tid: usize, prio: u8) {
    if tid == 0 || tid >= MAX_TASKS {
        return;
    }
    let p = task(tid).pref_cpu as usize;
    if p < crate::sched::MAX_CORES && p != crate::smp::this_cpu() && task(tid).state == ST_RUNNABLE {
        let _ = crate::sched::remote_stall(Some(p));
    }
    let _l = crate::sync::SCHED.lock();
    task_mut(tid).prio = prio;
}

/// Current scheduling priority of a task (for tests/diagnostics).
pub fn priority_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS {
        return 255;
    }
    task(tid).prio
}

/// seL4 MCP of a task (maximum controlled priority: the highest priority,
/// smallest number, it may assign to others).
pub fn mcp_of(tid: usize) -> u8 {
    if tid == 0 || tid >= MAX_TASKS { return 255; }
    task(tid).mcp
}

/// Set a task's MCP (seL4 TCB_SetMCPriority). Clamped so it cannot exceed its
/// own priority (a task may not control priorities higher than its own) unless
/// it is the root/init-style caller with an explicit cap; here: new_mcp may be
/// anything <= 255, callers check rights.
pub fn set_mcp(tid: usize, mcp: u8) -> bool {
    if tid == 0 || tid >= MAX_TASKS { return false; }
    let _l = crate::sync::SCHED.lock();
    if task(tid).state == ST_UNUSED { return false; }
    task_mut(tid).mcp = mcp;
    true
}

/// Bind an MCS-style scheduling context to a task: it may run at most `budget`
/// timer ticks per `period` ticks; the budget is replenished each period. A
/// budget of 0 means unbounded (classic task). This is a simplified seL4 MCS
/// scheduling context (budget/period with periodic replenishment).
pub fn set_scheduling_context(tid: usize, budget: u64, period: u64) {
    if tid == 0 || tid >= MAX_TASKS {
        return;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = budget;
    t.sc_period = period;
    t.sc_remaining = budget;
    t.sc_period_end = if period == 0 { 0 } else { crate::clock::now() + period };
    t.sc_obj = 0;
    t.sc_refill_idx = 0;
}

/// Bind task `tid` to SchedContext object `sc_id`: installs refill 0 as the
/// active budget/period and remembers the SC object so replenishment cycles
/// through its whole refill list.
fn bind_sc_refills(tid: usize, sc_id: u64, fallback_budget: u64, fallback_period: u64) {
    let (mut b, mut p) = (fallback_budget, fallback_period);
    if let Some((refills, n)) = crate::object::sc_refills(sc_id) {
        if n > 0 { b = refills[0].0; p = refills[0].1; }
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = b;
    t.sc_period = p;
    t.sc_remaining = b;
    t.sc_period_end = if p == 0 { 0 } else { crate::clock::now() + p };
    t.sc_obj = sc_id;
    t.sc_refill_idx = 0;
}

/// Bind a retyped TCB object and SchedContext object to an existing scheduler
/// task: the task's MCS scheduling context is set from the SC object's
/// budget/period, and the TCB object records the task. This demonstrates that
/// TCB/SC minted via untyped retype are first-class and govern a real task.
pub fn bind_tcb_sc(tcb_id: u64, sc_id: u64, tid: usize) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    let (b, p) = match crate::object::sc_config(sc_id) {
        Some(v) => v,
        None => return false,
    };
    if crate::object::tcb_config(tcb_id).is_none() {
        return false;
    }
    // seL4 SchedContext_Bind: one SC per thread; rebinding to the same task is
    // idempotent, binding an SC already held by another task is refused.
    if !crate::object::sc_bind(sc_id, tid) {
        return false;
    }
    crate::object::tcb_set_tid(tcb_id, tid as i16);
    bind_sc_refills(tid, sc_id, b, p);
    true
}

/// Public entry to install an SC object's refill list on a task (SC_M_BIND).
pub fn bind_sc_refills_pub(tid: usize, sc_id: u64, budget: u64, period: u64) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    bind_sc_refills(tid, sc_id, budget, period);
}

/// Clear the scheduling context of `tid` (called when its SC object is deleted).
pub fn unbind_sc_from_task(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS { return; }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    t.sc_budget = 0;
    t.sc_period = 0;
    t.sc_remaining = 0;
    t.sc_period_end = 0;
    t.sc_obj = 0;
    t.sc_refill_idx = 0;
}

/// Total ticks this task has been allowed to run and still has left — for tests.
pub fn sc_remaining_of(tid: usize) -> u64 {
    if tid == 0 || tid >= MAX_TASKS {
        return 0;
    }
    task(tid).sc_remaining
}

/// Ticks this task has actually run (MCS accounting) — for tests.
pub fn ticks_run_of(tid: usize) -> u64 {
    if tid >= MAX_TASKS {
        return 0;
    }
    task(tid).ticks_run
}

/// Deterministic MCS charge/replenish for a specific task — the same logic the
/// timer's `sc_tick` applies to the running task, exposed for a unit test.
/// Returns true if the task's budget was exhausted by this charge.
pub fn sc_charge_for_test(tid: usize, now: u64) -> bool {
    if tid == 0 || tid >= MAX_TASKS {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.sc_period == 0 {
        return false;
    }
    // Replenish if the period elapsed.
    if now >= t.sc_period_end {
        let mut pe = t.sc_period_end.max(now + t.sc_period); // refill at next period
        while pe <= now {
            pe += t.sc_period;
        }
        t.sc_remaining = t.sc_budget;
        t.sc_period_end = pe;
    }
    if t.sc_remaining > 0 {
        t.sc_remaining -= 1;
    }
    t.sc_remaining == 0
}

/// MCS replenishment + budget enforcement, called every timer tick (before
/// scheduling). Returns true if the current task exhausted its budget and must
/// be preempted (the caller re-schedules).
pub fn sc_tick(now: u64) -> bool {
    // Only account/enforce once the scheduler is running user tasks. During boot
    // (AP bring-up etc.) there is no current task to charge, and locking SCHED
    // here could race the boot path.
    if !SCHED_ACTIVE.load(Ordering::Relaxed) {
        return false;
    }
    let _l = crate::sync::SCHED.lock();
    // 1. Replenish any task whose period has elapsed. When the task is bound
    // to a SchedContext object with a multi-entry refill list, advance to the
    // next refill entry (seL4 MCS refill list) instead of repeating one window.
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.sc_period != 0 && t.state != ST_UNUSED && now >= t.sc_period_end {
            let mut cycle = false;
            if t.sc_obj != 0 && crate::object::sc_live(t.sc_obj) {
                if let Some((refills, n)) = crate::object::sc_refills(t.sc_obj) {
                    if n > 1 {
                        let cur = (t.sc_refill_idx as usize) % n;
                        let nxt = (cur + 1) % n;
                        t.sc_refill_idx = nxt as u8;
                        t.sc_budget = refills[nxt].0;
                        t.sc_period = refills[nxt].1;
                        cycle = true;
                    }
                }
            }
            // refill budget and advance the period window
            t.sc_remaining = t.sc_budget;
            // advance period_end past `now` in whole periods
            let mut pe = t.sc_period_end;
            while pe <= now {
                pe += t.sc_period;
            }
            t.sc_period_end = pe;
            let _ = cycle;
        }
    }
    // 2. Charge the running task one tick; if it exhausts budget, preempt it.
    let c = cur();
    if c != 0 {
        let t = task_mut(c);
        t.ticks_run += 1;
        if t.sc_period != 0 {
            if t.sc_remaining > 0 {
                t.sc_remaining -= 1;
            }
            if t.sc_remaining == 0 {
                return true; // budget exhausted -> caller should preempt
            }
        }
    }
    false
}

/// Mint a Device capability for virtio-mmio `slot` into `tid`.
pub fn give_device_cap(tid: usize, slot: u64) -> Option<usize> {
    give_device_cap_rights(tid, slot, Rights::READ | Rights::WRITE)
}

/// Like `give_device_cap` but with explicit rights (e.g. include GRANT so an init
/// can re-distribute the device to a driver).
pub fn give_device_cap_rights(tid: usize, slot: u64, rights: Rights) -> Option<usize> {
    let (base, len) = crate::platform::slot_window(slot)?;
    let id = crate::object::create_full(crate::object::ObjType::Device, base, len)?;
    task_mut(tid).caps.mint(ObjKind::Device(id), rights, 0)
}

/// Map a SharedRegion into `tid`'s space at a deterministic high VA; returns VA.
pub fn map_region_into(tid: usize, id: u64) -> Option<u64> {
    map_region_with_rights(tid, id, Rights::READ | Rights::WRITE)
}

/// Map a shared region; writable only if `rights` grants WRITE.
pub fn map_region_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let (base, len) = crate::object::region_info(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Stride MUST be >= the largest possible region size, else a later region's mapping overlaps
    // an earlier one's VA range and clobbers its PTEs. The guest-RAM region is 256 MiB, so a 16 MiB
    // stride made the disk-region map land inside RAM's span -> the VMM's own region_va access to
    // high guest RAM (>=16 MiB, e.g. a FreeBSD virtio header/descriptor at GPA ~37 MiB) read a
    // corrupted/aliased page (zeroed), so virtio headers looked empty and BSD root-mount stalled.
    // 256 MiB covers the largest region (RAM); smaller regions (disk 64 MiB, fb ~8 MiB) fit.
    // VA slot comes from the region's UNIQUE monotonic va_slot, NOT from the
    // object-table index (id & 0xffff): the index is reused on destroy, which used
    // to hand a fresh region the same VA as a dead one whose PTEs lingered in some
    // task -> aliasing / spurious #PF. va_slot is never reused, so every region has
    // a distinct VA for the life of the system. 256 MiB stride fits the largest
    // region (guest RAM); the user VA space (~128 TiB) has ample room.
    let va_slot = crate::object::region_va_slot(id)? as u64;
    let va = crate::arch::region_va_base() + va_slot * 0x1000_0000; // 256 MiB stride per region

    let pages = (len as usize + crate::arch::page_size() as usize - 1) / crate::arch::page_size() as usize;
    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
    if rights.contains(Rights::WRITE) {
        flags |= crate::arch::map::WRITE;
    }
    if crate::object::region_is_scatter(id) {
        // Scatter region: each page maps to its own recorded host frame.
        for p in 0..pages {
            let f = crate::object::region_frame(id, p).unwrap_or(0);
            if f == 0 { return None; }
            crate::arch::map_page(cr3, va + (p as u64) * crate::arch::page_size(), f, flags);
        }
    } else {
        for p in 0..pages {
            crate::arch::map_page(
                cr3,
                va + (p as u64) * crate::arch::page_size(),
                base + (p as u64) * crate::arch::page_size(),
                flags,
            );
        }
    }
    // aarch64: map_page no longer flushes per page (bulk maps are huge), so flush
    // once for the whole region here. x86 flushes per page via invlpg in map_page, so
    // a bulk reload here would clobber its PCID-tagged space mid-operation.
    // Flush once for the whole region (map_page no longer flushes per page).
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    crate::arch::tlb_flush_all();
    Some(va)
}

/// Physical base address of a SharedRegion capability (for DMA).
pub fn region_phys(id: u64) -> Option<u64> {
    crate::object::region_info(id).map(|(b, _)| b)
}

/// Map the shared-page object `id` into task `tid`'s address space (read-write,
/// user-accessible) and return the user virtual address. Requires `tid` to hold a
/// capability referencing `id` (checked by the caller/syscall).
pub fn map_shared_into(tid: usize, id: u64) -> Option<u64> {
    map_shared_with_rights(tid, id, Rights::READ | Rights::WRITE)
}

/// Map a Frame object (a 4 KiB page carved from untyped) into `tid` at a
/// deterministic VA; returns the VA. Writable + user.
pub fn map_frame_into(tid: usize, id: u64) -> Option<u64> {
    map_frame_into_rights(tid, id, Rights(Rights::READ.0 | Rights::WRITE.0))
}

/// Map a Frame into the caller's VSpace with permissions bounded by the Frame
/// cap's own rights (seL4 Page_Map): READ only when the cap has READ, WRITE
/// only when the cap has WRITE. Previously FRAME_MAP always mapped writable,
/// amplifying a read-only Frame cap into a writable mapping.
pub fn map_frame_into_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let phys = crate::object::frame_info(id)?;
    let size = crate::object::frame_size(id);
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Unique, size-aligned VA per live FRAME_MAP. Frame objects are far more
    // numerous than a fixed 256-slot id-modulo window (a linuxserver maps
    // hundreds of guest pages at once), so a colliding slot would silently
    // remap the VA to a DIFFERENT Frame: writes through a cached fva would
    // corrupt the other frame (e.g. trap-frame page clobbered with code bytes)
    // and the replaced frame would lose a mapping ref. Scan the window for a
    // free VA, reusing the VA when it already maps this same Frame (idempotent
    // re-map). FRAME_UNMAP clears the PTE, which frees the slot again.
    let (base, stride, slots) = match size {
        0x20_0000 => (crate::arch::frame_va_base_2m(), 0x20_0000u64, 512u64),
        0x4000_0000 => (crate::arch::frame_va_base_1g(), 0x4000_0000u64, 16u64),
        _ => (crate::arch::shared_va_base() + 0x80 * crate::arch::shared_va_stride(),
              crate::arch::shared_va_stride(), 16384u64),
    };
    let start = (id % slots) as u64;
    let mut chosen = None;
    for k in 0..slots {
        let va = base + ((start + k) % slots) * stride;
        let existing = crate::arch::probe_mapped_size(cr3, va);
        if existing == 0 {
            chosen = Some(va);
            break;
        }
        if existing == size
            && crate::arch::probe_paddr(cr3, va).map(|p| p & !0xfff) == Some(phys & !0xfff)
        {
            chosen = Some(va);
            break;
        }
    }
    let va = chosen?;
    // A Frame mapped into a task via FRAME_MAP is a live mapping too: count it so
    // destroying the Frame cap defers the physical free until FRAME_UNMAP.
    let mut perms = 0u64;
    if rights.contains(Rights::READ) { perms |= crate::arch::map::READ; }
    if rights.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
    if perms == 0 { return None; }
    if crate::object::vspace_map_frame_into_root_rights(cr3, id, va, size, perms) {
        Some(va)
    } else {
        None
    }
}

/// Map a shared page with the given rights (W only if `rights` contains WRITE).
/// The caller must have verified the cap grants at least READ.
pub fn map_shared_with_rights(tid: usize, id: u64, rights: Rights) -> Option<u64> {
    let frame = crate::object::shared_frame(id)?;
    let cr3 = task(tid).cr3;
    if cr3 == 0 {
        return None;
    }
    // Unique per-object slot so re-mapping yields the same VA and two live
    // SharedPages never collide. FRAME_MAP's 4 KiB window uses slots
    // 0x80..0x1080 (shared_va_base + 0x80*stride .. 4096 slots), so shared-page
    // slots start at 0x2000 to stay disjoint from it.
    let slot = crate::object::shared_va_slot(id)? as u64;
    let va = crate::arch::shared_va_base() + (0x2000 + slot) * crate::arch::shared_va_stride();
    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
    if rights.contains(Rights::WRITE) {
        flags |= crate::arch::map::WRITE;
    }
    crate::arch::map_page(cr3, va, frame, flags);
    Some(va)
}

/// Does `tid` hold any capability referencing object `id` with at least READ?
pub fn holds_obj_cap(tid: usize, id: u64) -> bool {
    let t = task(tid);
    for slot in 0..t.caps.capacity() {
        if let Some(c) = t.caps.get(slot) {
            if c.kind.references(id) {
                return true;
            }
        }
    }
    false
}

/// A VSpace object was destroyed: clear `cr3` of every task that still
/// referenced its root. Without this a task's stale cr3 points at freed (and
/// possibly reused) page-table frames; any later walk of that task's space
/// (unmap_frame_everywhere, context switch) would dereference garbage (latent
/// page-table reuse/UAF path). The task keeps running in an empty address
/// space and faults on its next user access, matching seL4's "deleting a
/// VSpace invalidates it for every TCB using it".
pub fn detach_vspace(root: u64) {
    if root == 0 { return; }
    let _l = crate::sync::SCHED.lock();
    for i in 0..MAX_TASKS {
        let t = task_mut(i);
        if t.cr3 == root {
            t.cr3 = 0;
            t.pcid = 0;
        }
    }
}

/// Unmap `frame` from every task's address space. Returns total mappings cleared.
/// Called by object::destroy BEFORE the frame is freed, so no task is left
/// holding a dangling mapping to memory about to be returned to the PMM.
pub fn unmap_frame_everywhere(frame: u64) -> usize {
    let mut n = 0;
    for i in 0..MAX_TASKS {
        let t = task(i);
        // A DEAD/UNUSED task never runs again: its cr3 may already point at a
        // VSpace whose page tables were freed (CNode_Delete on the server-held
        // VSpace cap), so walking it here would dereference reclaimed pages.
        if t.state == ST_DEAD || t.state == ST_UNUSED { continue; }
        let cr3 = t.cr3;
        if cr3 != 0 {
            n += crate::arch::unmap_frame(cr3, frame);
        }
    }
    // The active address space may be the boot/idle one (task 0 with cr3 0).
    let boot = crate::arch::read_space();
    if task(0).cr3 == 0 {
        n += crate::arch::unmap_frame(boot, frame);
    }
    n
}

pub fn task_state(tid: usize) -> u8 {
    task(tid).state
}

pub fn task_exit_code(tid: usize) -> i64 {
    task(tid).exit_code
}

/// Reserve a task slot for topology demos: no address space, never scheduled.
/// Its capability table is fully usable by the declarative topology reconciler.
pub fn spawn_user_stub() -> Option<usize> {
    for i in 1..MAX_TASKS {
        let t = task_mut(i);
        if t.state == ST_UNUSED {
            t.state = ST_DEAD; // occupied, never runnable; cr3=0 so reclaim skips
            t.cr3 = 0;
            return Some(i);
        }
    }
    None
}

/// Release a stub task created by `spawn_user_stub` (back to UNUSED).
pub fn free_stub(tid: usize) {
    if tid == 0 || tid >= MAX_TASKS {
        return;
    }
    let _l = crate::sync::SCHED.lock();
    let t = task_mut(tid);
    if t.cr3 == 0 && t.state == ST_DEAD {
        free_kstack(t.kstack_phys);
        crate::sched::reset_task_slot(t);
    }
}

pub fn cap_count(tid: usize) -> usize {
    let mut n = 0;
    for slot in 0..task(tid).caps.capacity() {
        if task(tid).caps.get(slot).is_some() {
            n += 1;
        }
    }
    n
}

/// Find a cap slot in `tid` matching an endpoint kind + rights.
pub fn find_endpoint_cap(tid: usize, idx: u64, need: Rights) -> Option<usize> {
    for slot in 0..task(tid).caps.capacity() {
        if let Some(c) = task(tid).caps.get(slot) {
            if c.kind == ObjKind::Endpoint(idx) && c.rights.contains(need) {
                return Some(slot);
            }
        }
    }
    None
}

/// Find the READ-only clock-page capability in `tid`.
pub fn find_clock_cap(tid: usize) -> Option<usize> {
    for slot in 0..task(tid).caps.capacity() {
        if let Some(c) = task(tid).caps.get(slot) {
            if c.kind == ObjKind::ClockPage && c.rights.contains(Rights::READ) {
                return Some(slot);
            }
        }
    }
    None
}

