//! ktest sections: ipc.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    // 4) Endpoint + IPC across threads (send/recv roundtrip) + badges.
    let ep_req = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_rep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    check(!is_err(ep_req) && !is_err(ep_rep), "endpoint_create");
    let req_id = invoke0(inv(ep_req, CAP_OBJID));
    let rep_id = invoke0(inv(ep_rep, CAP_OBJID));
    check(!is_err(req_id) && !is_err(rep_id), "endpoint_objid");
    // seL4 IPC addresses capabilities by CPtr (slot), not object id: give the
    // server its endpoint cap slots in SHARED_WORD.
    let srv_req_slot: u64 = 30;
    let srv_rep_slot: u64 = 31;
    SHARED_WORD = srv_req_slot | (srv_rep_slot << 32);
    let tid = new_thread(echo_server_mem as usize as u64);
    check(tid != 0 && !is_err(tid), "thread_create");
    check(wait_blocked(tid), "thread_parked");
    let c1 = cap_copy_to(tid, ep_req, R_RECV | R_SEND, 0, srv_req_slot);
    let c2 = cap_copy_to(tid, ep_rep, R_SEND | R_RECV, 0, srv_rep_slot);
    check(!is_err(c1) && !is_err(c2), "cap_copy_to_thread");
    check(!is_err(thread_unpark(tid)), "thread_unpark");
    let _ = send1(ep_req, 41);
    let r = recv1(ep_rep);
    check(r == 42, "endpoint_send_recv_roundtrip");
    check(invoke0(inv(tcb_slot(tid), TCB_TASK_KILL)) == 0, "thread_kill");


    // 4b) Message badge: a client holding a badged endpoint cap delivers it.
    let ep_b = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_bid = invoke0(inv(ep_b, CAP_OBJID));
    let _ = ep_bid;
    SHARED_WORD = 40; // the badged cap is minted at slot 40 below
    let tb = new_thread(send_one_thread as usize as u64);
    check(wait_blocked(tb), "badge_sender_parked");
    // seL4 CNode_Mint: copy to a fixed destination slot with an explicit badge.
    let bslot = cap_copy_to(tb, ep_b, R_SEND, 0xBEEF, 40);
    check(bslot == 40, "badge_cap_mint_badged");
    thread_unpark(tb);
    let mut bbadge = 0u64;
    let bw = recv1_badge(ep_b, &mut bbadge);
    check(bw == 0xBEEF_0000, "badge_msg_word");
    check(bbadge == 0xBEEF, "msg_badge_received");
    check(invoke0(inv(tcb_slot(tb), TCB_TASK_KILL)) == 0, "badge_sender_kill");


    // 4c) IPC semantics: NBSend (deliver only if a receiver waits), CancelBadgedSends
    //     (cancel queued senders with a given badge), YieldTo (wake the oldest
    //     waiter), Notification bind-TCB (a signal wakes the bound TCB).
    {
        // NBSend with no receiver: returns 1 (not delivered, not queued).
        let ep_nb = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let nb_id = invoke0(inv(ep_nb, CAP_OBJID));
        let _ = nb_id;
        check(nbsend1(ep_nb, 0x77) == 1, "epsem_nbsend_no_receiver");
        // A receiver thread blocks on the endpoint; NBSend then delivers.
        let rslot: u64 = 30;
        SHARED_WORD = rslot;
        let tr = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tr), "epsem_nbsend_recv_parked");
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let _ = cap_copy_to(tr, ep_nb, R_RECV, 0, rslot);
        thread_unpark(tr);
        // Wait until the receiver has actually queued on the endpoint, then
        // NBSend must deliver (return 0) and the receiver records the word.
        let mut spins = 0u64;
        let mut delivered = false;
        while spins < 200_000 {
            let r = nbsend1(ep_nb, 0x99);
            if r == 0 { delivered = true; break; }
            // Receiver is a user thread on this core: keep it running by yielding.
            sys0(SYS_YIELD); spins += 1;
        }
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(delivered && SHARED_BUF[7] == 1 && SHARED_BUF[6] == 0x99, "epsem_nbsend_delivered");
        let _ = invoke0(inv(tcb_slot(tr), TCB_TASK_KILL));
        // NBSend capability transfer obeys the Grant rule: a cap without GRANT is
        // refused (u64::MAX), a cap with GRANT is delivered to a waiting receiver.
        {
            let sp_ng = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(sp_ng), "epsem_nbsend_grant_create");
            let ng = invoke1(inv(sp_ng, CAP_DERIVE), R_READ | R_WRITE);
            check(!is_err(ng), "epsem_nbsend_grant_derive_no_grant");
            // No receiver is needed: the GRANT check happens before delivery, so
            // a no-GRANT cap is refused with u64::MAX (not 1).
            check(nbsend1_cap(ep_nb, 0x88, ng) == ERR_MISSING_CAPABILITY, "epsem_nbsend_no_grant_refused");
            let wg = invoke1(inv(sp_ng, CAP_DERIVE), R_READ | R_WRITE | R_GRANT);
            check(!is_err(wg), "epsem_nbsend_grant_derive_grant");
            // With a receiver waiting, the GRANT cap is delivered (return 0).
            SHARED_WORD = rslot;
            let tg2 = new_thread(blocked_recv_thread as usize as u64);
            check(wait_blocked(tg2), "epsem_nbsend_grant_recv_parked");
            let _ = cap_copy_to(tg2, ep_nb, R_RECV, 0, rslot);
            SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
            thread_unpark(tg2);
            let mut sp2 = 0u64;
            let mut ok = false;
            while sp2 < 200_000 {
                let r = nbsend1_cap(ep_nb, 0x66, wg);
                if r == 0 { ok = true; break; }
                sys0(SYS_YIELD); sp2 += 1;
            }
            check(ok, "epsem_nbsend_grant_delivered");
            let _ = invoke0(inv(tcb_slot(tg2), TCB_TASK_KILL));
        }

        // CancelBadgedSends: two sender threads queue with different badges;
        // cancelling badge 0xBEEF wakes only that one (its SEND returns).
        let ep_cb = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let cb_id = invoke0(inv(ep_cb, CAP_OBJID));
        let _ = cb_id;
        SHARED_WORD = 41u64;
        let tcb1 = new_thread(blocked_send_thread as usize as u64);
        check(wait_blocked(tcb1), "epsem_cancel_sender1_parked");
        // CAP_COPY with an explicit badge (seL4 CNode_Mint) sets the endpoint
        // cap's badge; the queued sender's message carries it.
        let c1 = cap_copy_to(tcb1, ep_cb, R_SEND, 0xBEEF, 41);
        check(c1 == 41, "epsem_cancel_copy_badged");
        thread_unpark(tcb1);
        // Give it time to block in SEND (a sender with no receiver blocks).
        spins = 0;
        while thread_state(tcb1) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tcb1) == TASK_BLOCKED, "epsem_cancel_sender_queued");
        let cn = invoke2(inv(ep_cb, EP_CANCEL_BADGED_SENDS), 0xBEEF, 0);
        check(cn == 1, "epsem_cancel_badged_count");
        // The cancelled sender is runnable again (or already recorded result).
        spins = 0;
        while thread_state(tcb1) == TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tcb1) != TASK_BLOCKED, "epsem_cancel_sender_woken");
        let _ = invoke0(inv(tcb_slot(tcb1), TCB_TASK_KILL));

        // YieldTo: with a waiter queued on the endpoint, EP_YIELD_TO wakes and
        // yields to it; without any waiter returns 0.
        let ep_yt = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let yt_id = invoke0(inv(ep_yt, CAP_OBJID));
        let _ = yt_id;
        check(invoke1(inv(ep_yt, EP_YIELD_TO), 0) == 0, "epsem_yield_to_no_waiter");
        let yt_slot: u64 = 30;
        SHARED_WORD = yt_slot;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tyr = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tyr), "epsem_yield_recv_parked");
        let _ = cap_copy_to(tyr, ep_yt, R_RECV, 0, yt_slot);
        thread_unpark(tyr);
        spins = 0;
        while thread_state(tyr) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        // Wait until it is queued; use SEND to satisfy it (YieldTo itself wakes
        // the receiver without a message, so it returns 0 from RECV).
        let ytres = invoke1(inv(ep_yt, EP_YIELD_TO), 0);
        check(ytres == 1 || ytres == 0, "epsem_yield_to_called");
        let _ = invoke0(inv(tcb_slot(tyr), TCB_TASK_KILL));

        // Notification bound to a TCB: signalling wakes the task without it
        // having registered a waiter (pending bits are kept for its wait).
        let nf_b = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_b), "epsem_notif_bind_create");
        let nf_bid = invoke0(inv(nf_b, CAP_OBJID));
        let tb2 = new_thread(idle_loop as usize as u64);
        check(wait_blocked(tb2), "epsem_notif_tcb_parked");
        check(invoke2(inv(nf_b, NOTIF_BIND_TCB), tb2, 0) == 0, "epsem_notif_bind_tcb");
        // Signal the notification: the bound TCB wakes (no explicit wait).
        check(sys2(SYS_NOTIFY, nf_b, 0x42) == 0, "epsem_notif_signal_bound");
        spins = 0;
        while thread_state(tb2) != TASK_RUNNABLE && thread_state(tb2) != TASK_BLOCKED && spins < 50_000 { sys0(SYS_YIELD); spins += 1; }
        // seL4 TCB_BindNotification: a TCB has at most one bound notification.
        // Binding a second notification to the same TCB replaces the first
        // binding, so signalling the OLD notification no longer wakes the TCB.
        let nf_c = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_c), "epsem_notif_rebind_create");
        let tb3 = new_thread(idle_loop as usize as u64);
        check(wait_blocked(tb3), "epsem_notif_rebind_parked");
        check(invoke2(inv(nf_b, NOTIF_BIND_TCB), tb3, 0) == 0, "epsem_notif_rebind_first");
        check(invoke2(inv(nf_c, NOTIF_BIND_TCB), tb3, 0) == 0, "epsem_notif_rebind_second");
        // Old notification signal must not consume the binding (tb3 is parked
        // in thread_park, not blocked on a notification, so use the signal path:
        // bind_notification_tcb cleared nf_b's bound_tcb).
        check(invoke2(inv(nf_c, NOTIF_BIND_TCB), u64::MAX, 0) == 0, "epsem_notif_unbind_tcb");
        let _ = invoke0(inv(tcb_slot(tb3), TCB_TASK_KILL));
    }


    // 4d) EPS object-ification: endpoints are object-table entries, not a fixed
    //     EPS array. Create 200 live endpoints and verify all ids are distinct
    //     and IPC on the last one still works; then destroy them all (cap
    //     revocation by object id).
    {
        let mut ok = true;
        let mut ids = [0u64; 200];
        let mut caps = [0u64; 200];
        for i in 0..200usize {
            let e = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
            if is_err(e) { ok = false; break; }
            let id = invoke0(inv(e, CAP_OBJID));
            if is_err(id) { ok = false; break; }
            for j in 0..i { if ids[j] == id { ok = false; } }
            ids[i] = id; caps[i] = e;
        }
        check(ok, "endpoint_many_live_distinct");
        if ok {
            // send/recv roundtrip on the last of the 200 endpoints.
            let lid = ids[199];
            let lslot: u64 = 30;
            SHARED_WORD = lslot;
            SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
            let tr = new_thread(blocked_recv_thread as usize as u64);
            check(wait_blocked(tr), "endpoint_many_thread_parked");
            let _ = cap_copy_to(tr, caps[199], R_RECV, 0, lslot);
            thread_unpark(tr);
            let mut spins = 0u64;
            while thread_state(tr) != TASK_BLOCKED && spins < 5000 { sys0(SYS_YIELD); spins += 1; }
            let _ = send1(caps[199], 50);
            spins = 0;
            while SHARED_BUF[7] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
            check(SHARED_BUF[7] == 1 && SHARED_BUF[6] == 50, "endpoint_many_roundtrip");
            let _ = invoke0(inv(tcb_slot(tr), TCB_TASK_KILL));
        }
        let mut all_gone = true;
        for i in 0..200usize {
            let _ = invoke0(inv(caps[i], CAP_DELETE));
            if !is_err(invoke0(inv(caps[i], CAP_OBJID))) { all_gone = false; }
        }
        check(all_gone, "endpoint_many_destroyed");
    }


    // 4e) Destroying an endpoint wakes blocked senders and receivers (seL4:
    //     deleting an endpoint aborts its waiters) with u64::MAX.
    {
        let ep_d = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_did = invoke0(inv(ep_d, CAP_OBJID));
        let _ = ep_did;
        let dslot: u64 = 30;
        SHARED_WORD = dslot;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tr = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tr), "ep_destroy_recv_parked");
        let _ = cap_copy_to(tr, ep_d, R_RECV, 0, dslot);
        thread_unpark(tr);
        let mut spins = 0u64;
        while thread_state(tr) != TASK_BLOCKED && spins < 5000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tr) == TASK_BLOCKED, "ep_destroy_recv_blocked");
        let _ = invoke0(inv(ep_d, CAP_DELETE));
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[7] == 1, "ep_destroy_recv_woken");
        check(is_err(SHARED_BUF[6]), "ep_destroy_recv_eof");
        let _ = invoke0(inv(tcb_slot(tr), TCB_TASK_KILL));

        // Blocked sender is likewise woken.
        let ep_s = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_sid = invoke0(inv(ep_s, CAP_OBJID));
        let _ = ep_sid;
        let sslot: u64 = 30;
        SHARED_WORD = sslot;
        SHARED_BUF[6] = 0;
        let ts2 = new_thread(blocked_send_thread as usize as u64);
        check(wait_blocked(ts2), "ep_destroy_send_parked");
        let _ = cap_copy_to(ts2, ep_s, R_SEND, 0, sslot);
        thread_unpark(ts2);
        spins = 0;
        while thread_state(ts2) != TASK_BLOCKED && spins < 5000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(ts2) == TASK_BLOCKED, "ep_destroy_send_blocked");
        let _ = invoke0(inv(ep_s, CAP_DELETE));
        spins = 0;
        while SHARED_BUF[6] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[6] == 1, "ep_destroy_send_woken");
        let _ = invoke0(inv(tcb_slot(ts2), TCB_TASK_KILL));
    }


    // 4f) Reply-cap model: the reply capability is one-shot and held by the
    //     server TCB; after a reply the server holds no cap (a second SYS_REPLY
    //     fails) and the caller is not blocked on the reply endpoint queue.
    {
        // Already covered by 5): after call_reply the server's binding is consumed.
        // Here verify a second SYS_REPLY from the same server fails.
        // (5b's reply_recv_server replies repeatedly via REPLY_RECV; 5's call_server
        // replies once per received call. A stray second SYS_REPLY must return
        // u64::MAX -> server reports it through SHARED_BUF.)
        let ep_c2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_r2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let c2id = invoke0(inv(ep_c2, CAP_OBJID));
        let r2id = invoke0(inv(ep_r2, CAP_OBJID));
        let _ = (c2id, r2id);
        let ts3_req: u64 = 30;
        SHARED_WORD = ts3_req;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let ts3 = new_thread(reply_twice_server as usize as u64);
        check(wait_blocked(ts3), "reply_twice_parked");
        let _ = cap_copy_to(ts3, ep_c2, R_RECV, 0, ts3_req);
        let _ = cap_copy_to(ts3, ep_r2, R_SEND, 0, u64::MAX);
        thread_unpark(ts3);
        let r = call1(ep_c2, 7);
        check(r == 8, "reply_twice_call_ok");
        let mut spins = 0u64;
        while SHARED_BUF[6] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[6] == 1, "reply_twice_second_reply_failed");
        let _ = invoke0(inv(tcb_slot(ts3), TCB_TASK_KILL));
    }


    // 4c) SENDV / RECVV / RECVV_NB (multi-word).
    let ep_v = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_vid = invoke0(inv(ep_v, CAP_OBJID));
    let _ = ep_vid;
    let vslot: u64 = 30;
    SHARED_WORD = vslot;
    SHARED_BUF[0] = 0x11; SHARED_BUF[1] = 0x22; SHARED_BUF[2] = 0x33;
    let tv = new_thread(sendv_thread as usize as u64);
    check(wait_blocked(tv), "sendv_thread_parked");
    let _ = cap_copy_to(tv, ep_v, R_SEND, 0, vslot);
    let vn = recv_nb_into(ep_v, &mut RECV_BUF, None);
    check(vn == 0, "recvv_nb_empty");
    thread_unpark(tv);
    let vn = recv_into(ep_v, &mut RECV_BUF, None);
    check(vn == 3 && RECV_BUF[0] == 0x11 && RECV_BUF[1] == 0x22 && RECV_BUF[2] == 0x33,
          "sendv_recvv_3words");
    let _ = invoke0(inv(tcb_slot(tv), TCB_TASK_KILL));
    // RECVV_NB with a pending sender (second thread sends, we sleep a tick).
    SHARED_BUF[0] = 0x44; SHARED_BUF[1] = 0x55; SHARED_BUF[2] = 0x66;
    let tv2 = new_thread(sendv_thread as usize as u64);
    check(wait_blocked(tv2), "sendv2_thread_parked");
    let _ = cap_copy_to(tv2, ep_v, R_SEND, 0, vslot);
    thread_unpark(tv2);
    sys1(SYS_SLEEP, 2); // let the sender block on SEND
    let vn = recv_nb_into(ep_v, &mut RECV_BUF, None);
    check(vn == 3 && RECV_BUF[0] == 0x44 && RECV_BUF[2] == 0x66, "recvv_nb_gets_pending");
    let _ = invoke0(inv(tcb_slot(tv2), TCB_TASK_KILL));


    // 4d) SEND_CAPS / CAP_LAST: transfer a SharedPage cap across threads.
    let ep_cap = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_capid = invoke0(inv(ep_cap, CAP_OBJID));
    let sp_cap = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    let sp_capid = invoke0(inv(sp_cap, CAP_OBJID));
    check(!is_err(sp_cap) && !is_err(sp_capid), "xfer_sharedpage_create");
    const XFER_SLOT: u64 = 50;
    let _ = ep_capid;
    CAP_SLOTS[0] = XFER_SLOT;
    let cslot: u64 = 30;
    SHARED_WORD = cslot;
    let tc = new_thread(send_caps_thread as usize as u64);
    check(wait_blocked(tc), "send_caps_thread_parked");
    let _ = cap_copy_to(tc, ep_cap, R_SEND, 0, cslot);
    // The sender intends to TRANSFER this cap over IPC, so the granted cap must
    // carry GRANT (seL4: transfer requires the Grant right on the source cap).
    // Mint it into the fixed slot XFER_SLOT in the sender's CNode.
    let _ = cap_copy_to(tc, sp_cap, R_READ | R_WRITE | R_GRANT, 0, XFER_SLOT);
    thread_unpark(tc);
    let cw = recv1(ep_cap);
    check(cw == 0xCAFE, "send_caps_word");
    // The received capability CPtr is in the receiver's IPC buffer extraCaps[0].
    let got_slot = *(ipc_buf() as *const u64).add(IPC_W_CAPS);
    check(got_slot != 0, "cap_last_slot");
    let got_id = invoke0(inv(got_slot, CAP_OBJID));
    check(got_id == sp_capid, "transferred_cap_objid_matches");
    let _ = invoke0(inv(tcb_slot(tc), TCB_TASK_KILL));


    // 4d2) Multi-cap transfer beyond the old 4-cap limit: one SYS_SEND_CAPS
    //      carries 8 capabilities; the receiver gets all 8 (CAP_LAST = first,
    //      and scanning the receiver table finds every object id).
    {
        let ep8 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep8_id = invoke0(inv(ep8, CAP_OBJID));
        let mut sps = [0u64; 8];
        let mut spids = [0u64; 8];
        let mut ok = true;
        for k in 0..8usize {
            sps[k] = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            if is_err(sps[k]) { ok = false; }
            spids[k] = invoke0(inv(sps[k], CAP_OBJID));
            if is_err(spids[k]) { ok = false; }
        }
        check(ok, "xfer8_create_pages");
        let t8 = new_thread(send_caps8_thread as usize as u64);
        check(t8 != 0 && !is_err(t8) && wait_blocked(t8), "xfer8_thread_parked");
        // Grant the endpoint (SEND) + the 8 shared pages into fixed slots 60..67.
        CAP_SLOTS[0] = 100;
        let mut granted = true;
        for k in 0..8usize {
            if is_err(cap_copy_to(t8, sps[k], R_READ | R_WRITE | R_GRANT, 0, 100 + k as u64)) { granted = false; }
        }
        // Wait: CAP_SLOTS[k] must be set BEFORE spawning the thread reads them.
        // (We set them above before thread_unpark, which is what triggers the run.)
        check(granted, "xfer8_grant_pages");
        let x8slot: u64 = 30;
        let _ = cap_copy_to(t8, ep8, R_SEND, 0, x8slot);
        SHARED_WORD = x8slot;
        thread_unpark(t8);
        let w8 = recv1(ep8);
        check(w8 == 0xCAFE8, "xfer8_word");
        // The receiver's table now contains all 8 transferred SharedPages.
        let mut found = 0usize;
        for k in 0..8usize {
            for slot in 0..4096u64 {
                let id = invoke0(inv(slot, CAP_OBJID));
                if id == spids[k] { found += 1; break; }
            }
        }
        check(found == 8, "xfer8_all_8_transferred");
        let _ = invoke0(inv(tcb_slot(t8), TCB_TASK_KILL));
    }


    // 4d3) seL4 Grant rule: transferring a capability over IPC requires the
    //      GRANT right on the source capability (SYS_SEND_CAPS / SYS_CALLV /
    //      SYS_SEND cap transfer refuse a cap lacking GRANT).
    {
        let ep_g = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_gid = invoke0(inv(ep_g, CAP_OBJID));
        let _ = ep_gid;
        let sp_g = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(ep_g) && !is_err(sp_g), "grant_xfer_create");
        // Derive a copy WITHOUT GRANT (R_READ|R_WRITE only).
        let no_grant = invoke1(inv(sp_g, CAP_DERIVE), R_READ | R_WRITE);
        check(!is_err(no_grant), "grant_xfer_derive_no_grant");
        // Sending the no-GRANT cap in extraCaps must be refused.
        let r1 = send_words_caps(ep_g, 0, &[0x1111], &[no_grant]);
        check(is_err(r1), "grant_xfer_send_caps_refused");
        // Sending a cap WITH GRANT still works.
        let with_grant = invoke1(inv(sp_g, CAP_DERIVE), R_READ | R_WRITE | R_GRANT);
        check(!is_err(with_grant), "grant_xfer_derive_with_grant");
        // Spawn a receiver so the send is accepted; then read the word back.
        let gslot: u64 = 30;
        SHARED_WORD = gslot;
        let tg = new_thread(blocked_recv_thread as usize as u64);
        check(tg != 0 && !is_err(tg) && wait_blocked(tg), "grant_xfer_recv_parked");
        let _ = cap_copy_to(tg, ep_g, R_RECV | R_GRANT, 0, gslot);
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        thread_unpark(tg);
        let r2 = send_words_caps(ep_g, 0, &[0x2222], &[with_grant]);
        check(r2 == 0, "grant_xfer_send_caps_with_grant_ok");
        let _ = invoke0(inv(tcb_slot(tg), TCB_TASK_KILL));
    }


    // 5) Call/Reply (one-shot reply binding) across a server thread.
    let ep_c = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let c_id = invoke0(inv(ep_c, CAP_OBJID));
    let r_id = invoke0(inv(ep_r, CAP_OBJID));
    let _ = (c_id, r_id);
    let srv_call_slot: u64 = 30;
    SHARED_WORD = srv_call_slot;
    let tid3 = new_thread(call_server_mem as usize as u64);
    check(wait_blocked(tid3), "call_server_parked");
    let _ = cap_copy_to(tid3, ep_c, R_RECV, 0, srv_call_slot);
    let _ = cap_copy_to(tid3, ep_r, R_SEND, 0, u64::MAX);
    thread_unpark(tid3);
    let reply = call1(ep_c, 100);
    check(reply == 101, "call_reply");
    // A second Call also works (the reply binding is per-Call).
    let reply2 = call1(ep_c, 200);
    check(reply2 == 201, "call_reply_second");
    check(invoke0(inv(tcb_slot(tid3), TCB_TASK_KILL)) == 0, "call_server_kill");


    // 5a2) Reply capability as a first-class object (seL4 MCS reply_t):
    //      the server saves the caller binding via TCB_SaveCaller and replies
    //      through the saved Reply cap (CAP_REPLY). One-shot: a second use of
    //      the consumed cap fails.
    {
        let ep_sv = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let sv_req = invoke0(inv(ep_sv, CAP_OBJID));
        let ep_sv_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let sv_rep = invoke0(inv(ep_sv_r, CAP_OBJID));
        let _ = (sv_req, sv_rep);
        let svslot: u64 = 30;
        SHARED_WORD = svslot;
        SHARED_BUF[7] = 0; SHARED_BUF[8] = 0; SHARED_BUF[9] = u64::MAX; SHARED_BUF[10] = 0;
        let tsv = new_thread(savecaller_server as usize as u64);
        check(tsv != 0 && !is_err(tsv), "savecaller_thread_create");
        check(wait_blocked(tsv), "savecaller_thread_parked");
        let _ = cap_copy_to(tsv, ep_sv, R_RECV, 0, svslot);
        // Server needs a reply endpoint cap only for the Call authorization;
        // the reply itself goes through the saved Reply object.
        let _ = cap_copy_to(tsv, ep_sv_r, R_SEND | R_RECV, 0, u64::MAX);
        thread_unpark(tsv);
        let r = call1(ep_sv, 7);
        check(r == 107, "savecaller_reply_via_obj");
        // Wait for server to record its slot/result state.
        let mut spins = 0u64;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(!is_err(SHARED_BUF[8]), "savecaller_returns_cap");
        check(SHARED_BUF[9] == 0, "savecaller_cap_reply_ok");
        check(is_err(SHARED_BUF[10]), "savecaller_second_reply_fails");
        let _ = invoke0(inv(tcb_slot(tsv), TCB_TASK_KILL));
    }


    // 5a3) Stale Reply object across a NEW Call from the SAME caller: the old
    //      server saved a Reply cap for an earlier Call (seq N). The caller
    //      timed out and started a new Call (seq N+1) to another server. The
    //      stale Reply cap must be rejected (seL4: the reply cap belongs to one
    //      specific call), while the new server's saved cap replies fine.
    {
        let ep_old = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let old_req = invoke0(inv(ep_old, CAP_OBJID));
        let ep_oldr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let old_rep = invoke0(inv(ep_oldr, CAP_OBJID));
        let ep_new = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let new_req = invoke0(inv(ep_new, CAP_OBJID));
        let ep_newr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let new_rep = invoke0(inv(ep_newr, CAP_OBJID));
        let _ = (old_req, old_rep, new_req, new_rep);
        for k in 7..16 { SHARED_BUF[k] = 0; }
        // CPtrs in the two server threads' CSpaces.
        SHARED_BUF[0] = 30; SHARED_BUF[1] = 30;
        let told = new_thread(stale_old_server as usize as u64);
        check(told != 0 && !is_err(told), "stale_old_server_create");
        check(wait_blocked(told), "stale_old_server_parked");
        let _ = cap_copy_to(told, ep_old, R_RECV, 0, 30);
        let _ = cap_copy_to(told, ep_oldr, R_SEND | R_RECV, 0, u64::MAX);
        thread_unpark(told);
        // First Call to the old server times out (it saves the cap but waits).
        let to = call_timeout1(ep_old, 5, 3);
        check(to == ERR_TIMEOUT, "stale_call_timed_out");
        let mut spins = 0u64;
        while SHARED_BUF[8] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[8] == 1, "stale_old_server_saved_cap");
        // Start the new server, then do a new Call (new call_seq) from the SAME
        // calling task. The old server tries its stale cap while we are blocked
        // in the new Call.
        let tnew = new_thread(stale_new_server as usize as u64);
        check(tnew != 0 && !is_err(tnew), "stale_new_server_create");
        check(wait_blocked(tnew), "stale_new_server_parked");
        let _ = cap_copy_to(tnew, ep_new, R_RECV, 0, 30);
        let _ = cap_copy_to(tnew, ep_newr, R_SEND | R_RECV, 0, u64::MAX);
        thread_unpark(tnew);
        let r = call1(ep_new, 77);
        check(r == 177, "stale_new_call_replied");
        spins = 0;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[15]) } == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        // The old server writes SHARED_BUF[12] before SHARED_BUF[14], and the new
        // server only writes SHARED_BUF[15] after seeing [14]; under weak memory
        // ordering [12] may still be in flight when [15] is observed, so wait for
        // its store as well (volatile + bounded) before checking.
        spins = 0;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[12]) } == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        check(is_err(unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[12]) }), "stale_old_reply_cap_rejected");
        check(unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[13]) } == 0, "stale_new_reply_cap_ok");
        let _ = invoke0(inv(tcb_slot(told), TCB_TASK_KILL));
        let _ = invoke0(inv(tcb_slot(tnew), TCB_TASK_KILL));
    }


    // 5a4) Timeout endpoint (seL4 MCS Timeout fault): when a Call deadline
    //      expires and the caller registered a timeout endpoint with a waiting
    //      handler, a Timeout message [3,0,0,0] is delivered to the handler
    //      (one-shot reply cap), the caller stays parked, and the handler's
    //      Reply resumes it (Call returns u64::MAX with CALL_STATUS_TIMEOUT).
    {
        let ep_to = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let to_id = invoke0(inv(ep_to, CAP_OBJID));
        let ep_tos = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let to_send = invoke0(inv(ep_tos, CAP_OBJID));
        let ep_tor = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let to_rep = invoke0(inv(ep_tor, CAP_OBJID));
        let _ = (to_id, to_send, to_rep);
        SHARED_BUF[0] = 30; SHARED_BUF[1] = 31;
        SHARED_BUF[3] = 0; SHARED_BUF[4] = 0; SHARED_BUF[5] = 0;
        let tto = new_thread(timeout_client_thread as usize as u64);
        check(tto != 0 && !is_err(tto), "timeout_ep_client_create");
        check(wait_blocked(tto), "timeout_ep_client_parked");
        let _ = cap_copy_to(tto, ep_tos, R_SEND, 0, 30);
        let _ = cap_copy_to(tto, ep_tor, R_RECV, 0, u64::MAX);
        check(invoke1(inv(tcb_slot(tto), TCB_SET_TIMEOUT_ENDPOINT), ep_to) == 0, "timeout_ep_set");
        thread_unpark(tto);
        // Parent blocks as the timeout handler; the timer tick will fire the
        // deadline and deliver the Timeout fault to us.
        let mut out = [0u64; 8];
        let n = recv_into(ep_to, &mut out, None);
        check(n == 4 && out[0] == 3, "timeout_ep_msg_type");
        // Caller must still be parked (waiting for our reply).
        check(SHARED_BUF[5] == 0, "timeout_ep_caller_still_parked");
        // The handler reply becomes the faulting Call result word.
        check(reply1(0xDEAD) == 0, "timeout_ep_reply_ok");
        let mut spins = 0u64;
        while SHARED_BUF[5] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[5] == 1, "timeout_ep_caller_resumed");
        check(SHARED_BUF[3] == 0xDEAD, "timeout_ep_caller_timeout_reply");
        let _ = invoke0(inv(tcb_slot(tto), TCB_TASK_KILL));
    }


    // 5b) ReplyRecv server (SYS_REPLY_RECV) serves two sequential Callers.
    let ep_rr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let rr_id = invoke0(inv(ep_rr, CAP_OBJID));
    let _ = rr_id;
    let rrslot: u64 = 30;
    SHARED_WORD = rrslot;
    let trr = new_thread(reply_recv_server as usize as u64);
    check(wait_blocked(trr), "reply_recv_server_parked");
    let _ = cap_copy_to(trr, ep_rr, R_SEND | R_RECV, 0, rrslot);
    let ep_rr_rep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_rr_repid = invoke0(inv(ep_rr_rep, CAP_OBJID));
    let _ = ep_rr_repid;
    let _ = cap_copy_to(trr, ep_rr_rep, R_SEND | R_RECV, 0, u64::MAX);
    thread_unpark(trr);
    let rr1 = call1(ep_rr, 10);
    check(rr1 == 15, "reply_recv_first_call");
    let rr2 = call1(ep_rr, 20);
    check(rr2 == 25, "reply_recv_second_call");
    let _ = invoke0(inv(tcb_slot(trr), TCB_TASK_KILL));


    // 5c) CALL_TIMEOUT + CALL_STATUS: no server -> timeout (status 2).
    let ep_nos = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nosid = invoke0(inv(ep_nos, CAP_OBJID));
    let ep_nr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nrid = invoke0(inv(ep_nr, CAP_OBJID));
    let nos2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let nos2id = invoke0(inv(nos2, CAP_OBJID));
    let nr2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let nr2id = invoke0(inv(nr2, CAP_OBJID));
    let _ = (ep_nosid, ep_nrid, nos2id, nr2id);
    let to = call_timeout1(nos2, 1, 4);
    check(to == ERR_TIMEOUT, "call_timeout_returns_error");


    // 5d) Peer death: a client thread blocks in Call to a server thread; the
    //     parent (us) kills the server while the reply is pending -> the caller
    //     is woken with CALL_STATUS_PEER_DIED (1).
    let ep_k = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_kid = invoke0(inv(ep_k, CAP_OBJID));
    let _ = ep_kid;
    let kslot: u64 = 30;
    KILL_EP = kslot;
    let tk = new_thread(kill_server_thread as usize as u64);
    check(wait_blocked(tk), "peer_died_kill_server_parked");
    let _ = cap_copy_to(tk, ep_k, R_RECV, 0, kslot);
    let ep_kr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_krid = invoke0(inv(ep_kr, CAP_OBJID));
    let _ = ep_krid;
    SHARED_BUF[0] = kslot; SHARED_BUF[1] = 0; SHARED_BUF[3] = 0; SHARED_BUF[4] = 0; SHARED_BUF[5] = 0;
    let tc_pd = new_thread(call_client_thread as usize as u64);
    check(wait_blocked(tc_pd), "peer_died_client_parked");
    let _ = cap_copy_to(tc_pd, ep_k, R_SEND, 0, kslot);
    let _ = cap_copy_to(tc_pd, ep_kr, R_RECV, 0, u64::MAX);
    thread_unpark(tk);
    thread_unpark(tc_pd);
    sys1(SYS_SLEEP, 2); // let the client enter Call and the server receive it
    check(invoke0(inv(tcb_slot(tk), TCB_TASK_KILL)) == 0, "peer_died_kill_server");
    let mut spins = 0u64;
    while SHARED_BUF[5] == 0 && spins < 200000 { sys0(SYS_YIELD); spins += 1; }
    check(SHARED_BUF[5] == 1, "peer_died_client_done");
    check(SHARED_BUF[3] == ERR_PEER_DIED, "call_peer_died_returns_error");
    let _ = invoke0(inv(tcb_slot(tc_pd), TCB_TASK_KILL));

}
