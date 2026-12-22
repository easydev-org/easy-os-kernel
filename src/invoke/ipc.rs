//! `op()` arms for the ipc subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::serial;
use crate::error::{is_err, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR};
use crate::syscall::*;

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<u64> {
    let _ = a4; let _ = a5;
    Some(match code {
        OP_LOG => {
            // Ring-3 diagnostic tag line ("[mk] syscall#1 log from task T
            // (rdi=tag)"). Mechanism only — the kernel keeps no marker state
            // and does not interpret tags. High-frequency trace tags are
            // filtered so the shared UART stays readable for the guest.
            let show = matches!((a0 >> 8) & 0xff, 0xDE | 0xC7 | 0xC8 | 0xDC | 0xDB | 0xDA | 0xE0 | 0xD0 | 0xE1 | 0xFA | 0xBE | 0xCC | 0xEF | 0xA0 | 0xB0 | 0xC0 | 0xC5 | 0xF0 | 0x70 | 0x61 | 0x62 | 0x63 | 0x64 | 0x71);
            if show {
                serial::write_str("[mk]   syscall#1 log from task ");
                serial::write_u32(tid as u32);
                serial::write_str(" (rdi=");
                serial::write_u64(a0);
                serial::write_str(")\n");
            }
            0
        }
        OP_EXIT => {
            serial::write_str("[mk]   task ");
            serial::write_u32(tid as u32);
            serial::write_str(" exit\n");
            sched::exit_with(a0 as i64);
        }
        OP_SEND => {
            // rdi = ep, rsi = word, rdx = cap slot to transfer (or u64::MAX)
            let ep = a0;
            let word = a1;
            let cap = if a2 == u64::MAX {
                None
            } else {
                match  { sched::task_caps_mut(tid).get(a2 as usize) } {
                    Some(c) => {
                        if !c.rights.contains(crate::cap::Rights::GRANT) { return Some(ERR_MISSING_CAPABILITY); }
                        Some(c)
                    }
                    None => None,
                }
            };
            sched::send(tid, ep, word, cap);
            0
        }
        OP_SENDV => {
            // rdi = ep, rsi = user ptr to u64 words, rdx = count (<= MSG_WORDS).
            let ep = a0;
            let count = (a2 as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            // Read the caller's word array through its page tables; a bad
            // pointer is an error, never a kernel fault.
            if count > 0 {
                let cr3 =  { sched::task_mut_ref(tid).cr3 };
                if cr3 == 0 || a1 < crate::user::USER_BASE
                    || crate::arch::probe_user_paddr(cr3, a1, false).is_none() { return Some(ERR_FAILED_LOOKUP); }
            }
            if !read_user_words(tid, a1, count, &mut m.words) { return Some(ERR_FAILED_LOOKUP); }
            m.len = count;
            sched::send_words(tid, ep, m);
            0
        }
        OP_RECVV => {
            // rdi = ep, rsi = user ptr to out u64 array, rdx = want count,
            // rcx = optional user ptr to receive the sender's BADGE (0 = skip).
            // seL4 seL4_Recv returns the capability badge with the message; this
            // replaces the former root OBJ_MSG_BADGE query.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            // Reject an invalid output pointer before blocking (consistent error
            // whether or not a message is pending).
            let cr3 =  { sched::task_mut_ref(tid).cr3 };
            if want > 0 {
                if cr3 == 0 || a1 < crate::user::USER_BASE
                    || crate::arch::probe_user_paddr(cr3, a1, true).is_none() { return Some(ERR_FAILED_LOOKUP); }
            }
            if a3 != 0 && (cr3 == 0 || a3 < crate::user::USER_BASE
                || crate::arch::probe_user_paddr(cr3, a3, true).is_none()) { return Some(ERR_FAILED_LOOKUP); }
            // seL4 abort semantics: an endpoint/notification destroyed while
            // waiting unblocks the waiter with ERR_REVOKED (same as the removed
            // single-word receive syscall).
            let r = sched::recv_words(tid, ep, want);
            if is_err(r) { return Some(r); }
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            if !write_user_words(tid, a1, &m.words, ncopy) { return Some(ERR_FAILED_LOOKUP); }
            if a3 != 0 {
                let b = [m.badge];
                if !write_user_words(tid, a3, &b, 1) { return Some(ERR_FAILED_LOOKUP); }
            }
            ncopy as u64
        }
        OP_RECVV_NB => {
            // rdi = ep, rsi = out u64 array, rdx = want count, rcx = optional
            // badge out ptr (0 = skip). Non-blocking.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            let cr3 =  { sched::task_mut_ref(tid).cr3 };
            if want > 0 {
                if cr3 == 0 || a1 < crate::user::USER_BASE
                    || crate::arch::probe_user_paddr(cr3, a1, true).is_none() { return Some(ERR_FAILED_LOOKUP); }
            }
            if a3 != 0 && (cr3 == 0 || a3 < crate::user::USER_BASE
                || crate::arch::probe_user_paddr(cr3, a3, true).is_none()) { return Some(ERR_FAILED_LOOKUP); }
            let mut m = sched::Msg::empty();
            let n = sched::try_recv_words(tid, ep, &mut m, want);
            if !write_user_words(tid, a1, &m.words, n) { return Some(ERR_FAILED_LOOKUP); }
            // Only write the badge when a message was actually consumed (n > 0);
            // otherwise leave the caller's out word untouched.
            if n > 0 && a3 != 0 {
                let b = [m.badge];
                if !write_user_words(tid, a3, &b, 1) { return Some(ERR_FAILED_LOOKUP); }
            }
            n as u64
        }
        OP_CALL => {
            // rdi = send_ep, rsi = reply_ep, rdx = word. Atomic send+recv.
            let send_ep = a0;
            let reply_ep = a1;
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call(tid, send_ep, reply_ep, m)
        }
        OP_CALLV => {
            // rdi = user ptr to a crate::idt::CallDesc. Full multi-word + capability Call.
            // Read the descriptor and its pointed-to arrays through the caller's page
            // tables (riscv M-mode does not translate user VAs).
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct CD { send_ep: u64, reply_ep: u64, in_words: u64, in_nwords: u64,
                        in_caps: u64, in_ncaps: u64, out_words: u64, out_nwords: u64,
                        out_caps: u64, out_ncaps: u64 }
            let mut cw = [0u64; 10];
            if !read_user_words(tid, a0, 10, &mut cw) { return Some(ERR_FAILED_LOOKUP); }
            let d = CD { send_ep: cw[0], reply_ep: cw[1], in_words: cw[2], in_nwords: cw[3],
                         in_caps: cw[4], in_ncaps: cw[5], out_words: cw[6], out_nwords: cw[7],
                         out_caps: cw[8], out_ncaps: cw[9] };
            let mut m = sched::Msg::empty();
            let in_n = (d.in_nwords as usize).min(sched::MSG_WORDS);
            if !read_user_words(tid, d.in_words, in_n, &mut m.words) { return Some(ERR_FAILED_LOOKUP); }
            m.len = in_n;
            let cap_n = (d.in_ncaps as usize).min(sched::MAX_XFER_CAPS);
            if cap_n > 0 {
                let mut cs = [0u64; 16];
                if !read_user_words(tid, d.in_caps, cap_n, &mut cs) { return Some(ERR_FAILED_LOOKUP); }
                for i in 0..cap_n {
                    let slot = cs[i] as usize;
                    if let Some(c) = sched::task_caps_mut(tid).get(slot) {
                        if !c.rights.contains(crate::cap::Rights::GRANT) { return Some(ERR_MISSING_CAPABILITY); }
                        m.xfer.push(c);
                    }
                }
            }
            sched::call_expect(tid, d.send_ep, d.reply_ep, m, (d.out_nwords as usize).min(sched::MSG_WORDS));
            // Copy the full reply message back to the caller's out arrays.
            let mut rm = sched::Msg::empty();
            let rn = sched::recv_message(tid, &mut rm);
            let out_n = (d.out_nwords as usize).min(rn).min(sched::MSG_WORDS);
            let mut wok = write_user_words(tid, d.out_words, &rm.words, out_n);
            // A capability delivered with the reply was minted into this task's
            // table by install_xfer; expose its slot (the most recent one).
            let last_slot =  { sched::task_mut_ref(tid).last_recv_slot };
            if last_slot >= 0 && (d.out_ncaps as usize) >= 1 {
                wok &= write_user_words(tid, d.out_caps, &[last_slot as u64], 1);
            }
            if !wok { return Some(ERR_INVALID_CAPABILITY); }
            out_n as u64
        }
        OP_CALL_TIMEOUT => {
            // rdi = send_ep, rsi = reply_ep, rdx = word, r10 = timeout ticks.
            // Returns the reply word, or ERR_PEER_DIED / ERR_TIMEOUT if the peer
            // died / the deadline elapsed (liveness).
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call_expect_timeout(tid, a0, a1, m, 1, a3)
        }
        OP_REPLY_RECV => {
            // seL4 ReplyRecv: reply to caller (rdx=word) + receive next on ep (rdi).
            sched::reply_recv(tid, a0, a2, 1)
        }
        OP_REPLY_RECV_REGS => {
            // a0 = recv_ep, a1 = reply word, a2 = out ptr, a3 = want | regs_n<<16,
            // a4 = regs ptr (0 = none). Write the replied task's TCB registers,
            // reply, then receive the next message on recv_ep.
            let recv_ep = a0;
            let word = a1;
            let out_ptr = a2;
            let want = (a3 & 0xffff) as usize;
            let regs_n = ((a3 >> 16) & 0xffff) as usize;
            let regs_ptr = a4;
            if want > sched::MSG_WORDS { return Some(ERR_RANGE_ERROR); }
            let mut regs = [0u64; crate::arch::TRAP_WORDS];
            let mut have_regs = false;
            if regs_ptr != 0 {
                if regs_n == 0 || regs_n > crate::arch::TRAP_WORDS { return Some(ERR_RANGE_ERROR); }
                if !read_user_words(tid, regs_ptr, regs_n, &mut regs[..regs_n]) { return Some(ERR_FAILED_LOOKUP); }
                have_regs = true;
            }
            if have_regs {
                // The task awaiting our reply is the caller of the last Call /
                // fault-endpoint message (its one-shot reply binding).
                let target =  { sched::task_mut_ref(tid).pending_reply_to };
                if target >= 0 {
                    let t = target as usize;
                    if !sched::write_delegated_frame(t, &regs[..regs_n], regs_n) {
                        return Some(ERR_INVALID_CAPABILITY);
                    }
                }
            }
            let r = sched::reply_recv(tid, recv_ep, word, want.max(1));
            if is_err(r) { return Some(r); }
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            if ncopy > 0 && out_ptr != 0 {
                if !write_user_words(tid, out_ptr, &m.words, ncopy) { return Some(ERR_FAILED_LOOKUP); }
            }
            if out_ptr != 0 {
                let b = [m.badge];
                if !write_user_words(tid, out_ptr + (want as u64) * 8, &b, 1) { return Some(ERR_FAILED_LOOKUP); }
            }
            ncopy as u64
        }
        OP_REPLY => {
            // rdi = reply word. Replies ONLY to the caller of the last Call via the
            // kernel-installed one-shot binding — no endpoint argument, so the
            // server cannot target an arbitrary endpoint (no confused deputy).
            if sched::reply(tid, a0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_REPLY_CAP => {
            // a0 = Reply cap slot, a1 = reply word. Validates the cap and the
            // still-pending Call (same caller + call sequence), delivers the
            // reply and consumes the Reply object (one-shot).
            let slot = a0 as usize;
            match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Reply(rid) => {
                        if sched::reply_via_obj(tid, rid, a1) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SAVE_CALLER => {
            // Turn the caller's pending one-shot reply binding (from the last
            // received Call) into a first-class Reply object cap in its own
            // table. seL4 TCB_SaveCaller. Consumes the implicit binding.
            let t = sched::task_mut_ref(tid);
            if t.pending_reply_to < 0 { return Some(ERR_INVALID_STATE); }
            let caller = t.pending_reply_to;
            let seq = t.pending_reply_seq;
            t.pending_reply_to = -1;
            t.pending_reply_ep = 0;
            t.pending_reply_seq = 0;
            match crate::object::create(crate::object::ObjType::Reply) {
                Some(id) => {
                    if !crate::object::reply_obj_set(id, caller, seq) { let _ = crate::object::destroy(id); return Some(ERR_INVALID_STATE); }
                    t.pending_reply_to = -1;
                    match sched::task_caps_mut(tid).mint(
                        crate::cap::ObjKind::Reply(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                        0,
                    ) {
                        Some(slot) => slot as u64,
                        None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                    }
                }
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_NOTIFY => {
            let slot = a0 as usize;
            // rsi = bits to OR into the notification (0 => bit 0).
            let bits = if a1 == 0 { 1 } else { a1 };
            match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        if c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::GRANT) {
                            sched::notify_bits_badged(id, bits, c.badge);
                            0
                        } else {
                            ERR_MISSING_CAPABILITY
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_WAIT_NOTIFY => {
            let slot = a0 as usize;
            match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        if c.rights.contains(crate::cap::Rights::READ)
                            || c.rights.contains(crate::cap::Rights::READ)
                            || c.rights.contains(crate::cap::Rights::GRANT) {
                            // Return the accumulated pending bits (seL4-style word)
                            // and, when the caller passes a badge out pointer in
                            // a1, deliver the notification badge there.
                            let (bits, badge) = sched::wait_notification_badged(id);
                            if is_err(bits) { return Some(bits); }
                            if a1 != 0 {
                                let b = [badge];
                                if !write_user_words(tid, a1, &b, 1) { return Some(ERR_FAILED_LOOKUP); }
                            }
                            bits
                        } else {
                            ERR_MISSING_CAPABILITY
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_NOTIFY_TRY => {
            // Non-blocking notification consume: take the pending bits of the
            // Notification cap in slot rdi (0 if none). Lets a supervisor poll in
            // its own loop without blocking on a single notification.
            let slot = a0 as usize;
            match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id)
                        if c.rights.contains(crate::cap::Rights::READ)
                            || c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::GRANT) =>
                    {
                        crate::object::try_consume(id).unwrap_or(0)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SEND_CAPS => {
            // rdi=ep, rsi=word, rdx=user ptr to array of u64 cap slots, r10=count.
            let ep = a0;
            let word = a1;
            let count = (a3 as usize).min(sched::MAX_XFER_CAPS);
            let mut x = sched::CapXfer::empty();
            // Read the caller's cap-slot array through its page tables.
            let mut slots = [0u64; 16];
            if count > 0 && !read_user_words(tid, a2, count, &mut slots) { return Some(ERR_FAILED_LOOKUP); }
            for i in 0..count {
                let slot = slots[i] as usize;
                if let Some(c) = sched::task_caps_mut(tid).get(slot) {
                    // seL4: transferring a capability over IPC requires the GRANT
                    // right on the source capability (no amplification: the
                    // receiver gets a cap no stronger than the source).
                    if !c.rights.contains(crate::cap::Rights::GRANT) { return Some(ERR_MISSING_CAPABILITY); }
                    // Capability transfer is a derivation too: record this cap's
                    // parent so revoking the sender's cap revokes the received one.
                    x.push(c);
                }
            }
            sched::send_multi(tid, ep, word, x);
            0
        }
        OP_EP_NB_SEND => {
            // a0 = Endpoint cap slot, a1 = word, a2 = optional cap slot (u64::MAX none).
            let slot = a0 as usize;
            let eid = match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let mut m = sched::Msg::one(a1);
            if a2 != u64::MAX {
                if let Some(c) =  { sched::task_caps_mut(tid).get(a2 as usize) } {
                    // seL4 Grant rule: NBSend capability transfer requires GRANT
                    // on the source capability (consistent with SYS_SEND /
                    // SYS_SEND_CAPS / SYS_CALLV).
                    if !c.rights.contains(crate::cap::Rights::GRANT) { return Some(ERR_MISSING_CAPABILITY); }
                    m.xfer.push(c);
                }
            }
            // Returns 0 on delivered, 1 if no receiver was waiting (not queued).
            if sched::nb_send(tid, eid, m) { 0 } else { 1 }
        }
        OP_EP_CANCEL_BADGED_SENDS => {
            // a0 = Endpoint cap slot, a1 = badge to cancel.
            let slot = a0 as usize;
            match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(eid) => sched::cancel_badged_sends(tid, eid, a1),
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_EP_YIELD_TO => {
            // a0 = Endpoint cap slot: yield to the oldest task blocked on it.
            let slot = a0 as usize;
            match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(eid)
                        if c.rights.contains(crate::cap::Rights::WRITE) =>
                    {
                        if sched::yield_to(tid, eid) { 1 } else { 0 }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CONSOLE_PUT => {
            // rdi = char. The minimal console primitive: emit one byte. Policy
            // (buffering, multi-client) lives in the ring-3 console server.
            crate::serial::write_byte(a0 as u8);
            0
        }
        OP_SELF => tid as u64,
        _ => return None,
    })
}
