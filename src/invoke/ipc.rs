//! `op()` arms for the ipc subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::serial;
use crate::error::{is_err, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY};
use crate::syscall::*;


/// Resolve a CPtr (raw cap slot word) to a live capability in the caller's
/// CSpace. Returns (slot, cap).
fn cptr_cap(tid: usize, raw: u64) -> Option<(usize, crate::cap::Cap)> {
    let slot = sched::cs_slot(tid, raw & 0xffff_ffff)?;
    let c = sched::task_caps(tid).get(slot)?;
    Some((slot, c))
}

/// Resolve an Endpoint CPtr to its object id and the capability's badge.
fn ep_cptr(tid: usize, raw: u64, need: crate::cap::Rights) -> Option<(u64, u64)> {
    let (_, c) = cptr_cap(tid, raw)?;
    if !c.rights.contains(need) { return None; }
    match c.kind {
        crate::cap::ObjKind::Endpoint(id) => Some((id, c.badge)),
        _ => None,
    }
}

/// Read the caller's IPC buffer words (word 0 = msgInfo, 1 = recv msgInfo,
/// 2.. = MRs, 14.. = extraCaps CPtrs, 22 = recv badge).
fn ipcbuf_read(tid: usize, idx: usize, count: usize, out: &mut [u64]) -> bool {
    let va = sched::task_ref(tid).ipcbuf_va;
    if va == 0 { return false; }
    read_user_words(tid, va + (idx as u64) * 8, count, out)
}
fn ipcbuf_write(tid: usize, idx: usize, words: &[u64], count: usize) -> bool {
    let va = sched::task_ref(tid).ipcbuf_va;
    if va == 0 { return false; }
    write_user_words(tid, va + (idx as u64) * 8, words, count)
}

/// Build a message from the caller's IPC buffer (seL4 message model):
/// msgInfo word 0 -> label/length/extraCaps; MR0..MRs from words 2..; the
/// extraCaps CPtrs from words 14.. must each carry GRANT (seL4 rule).
fn ipc_load_msg(tid: usize) -> Result<sched::Msg, u64> {
    let mut hdr = [0u64; 2];
    if !ipcbuf_read(tid, sched::IPC_MSGINFO, 2, &mut hdr) { return Err(ERR_FAILED_LOOKUP); }
    let mi = sched::MessageInfo(hdr[0]);
    let len = (mi.length() as usize).min(sched::MSG_WORDS);
    let mut m = sched::Msg::empty();
    m.label = mi.label();
    m.len = len;
    if len > 0 && !ipcbuf_read(tid, sched::IPC_MR0, len, &mut m.words) { return Err(ERR_FAILED_LOOKUP); }
    let extra = (mi.extra_caps() as usize).min(sched::MAX_XFER_CAPS);
    if extra > 0 {
        let mut cps = [0u64; sched::MAX_XFER_CAPS];
        if !ipcbuf_read(tid, sched::IPC_EXTRA_CAPS, extra, &mut cps) { return Err(ERR_FAILED_LOOKUP); }
        for i in 0..extra {
            match cptr_cap(tid, cps[i]) {
                Some((_, c)) => {
                    if !c.rights.contains(crate::cap::Rights::GRANT) { return Err(ERR_MISSING_CAPABILITY); }
                    m.xfer.push(c);
                }
                None => return Err(ERR_INVALID_CAPABILITY),
            }
        }
    }
    Ok(m)
}

/// Write a received message into the caller's IPC buffer (seL4 Recv model):
/// msgInfo (label/length/extraCaps/capsUnwrapped) at word 0, MR0.. at word 2,
/// installed cap slots as CPtrs at words 14.., badge at word 22. Returns the
/// number of MRs written.
fn ipc_store_msg(tid: usize, m: &sched::Msg, want: usize, reply_info: bool) -> Result<usize, u64> {
    let n = m.len.min(want).min(sched::MSG_WORDS);
    let cap_n = {
        let t = sched::task_ref(tid);
        (t.recv_cap_n as usize).min(sched::MAX_XFER_CAPS)
    };
    let mi = sched::MessageInfo::new(m.label, n as u64, cap_n as u64);
    let hdr = if reply_info {
        // word 0 = delivered msgInfo; word 1 = tag of the received message
        // (seL4 writes the received tag into word 1 on ReplyRecv/Call).
        [mi.raw(), sched::MessageInfo::new(m.label, n as u64, cap_n as u64).raw()]
    } else {
        [mi.raw(), 0]
    };
    if !ipcbuf_write(tid, sched::IPC_MSGINFO, &hdr, 2) { return Err(ERR_FAILED_LOOKUP); }
    if n > 0 && !ipcbuf_write(tid, sched::IPC_MR0, &m.words, n) { return Err(ERR_FAILED_LOOKUP); }
    if cap_n > 0 {
        let t = sched::task_ref(tid);
        let mut cps = [0u64; sched::MAX_XFER_CAPS];
        for i in 0..cap_n { cps[i] = t.recv_cap_slots[i] as u64; }
        if !ipcbuf_write(tid, sched::IPC_EXTRA_CAPS, &cps, cap_n) { return Err(ERR_FAILED_LOOKUP); }
    }
    let badge = [m.badge];
    if !ipcbuf_write(tid, sched::IPC_RECV_BADGE, &badge, 1) { return Err(ERR_FAILED_LOOKUP); }
    Ok(n)
}

/// Resolve a CPtr against another task's CSpace (used for CAP_M_REPLY: the
/// Reply capability may live in a different task's CNode).
fn cptr_cap_in(owner: usize, raw: u64) -> Option<(usize, crate::cap::Cap)> {
    let slot = sched::cs_slot(owner, raw & 0xffff_ffff)?;
    let c = sched::task_caps(owner).get(slot)?;
    Some((slot, c))
}

/// Clear the receive-capability slots recorded on the task (before a new recv).
fn ipc_clear_recv_caps(tid: usize) {
    let t = sched::task_mut_ref(tid);
    t.recv_cap_n = 0;
    t.last_recv_slot = -1;
    t.has_cap = false;
}

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<u64> {
    let _ = a3; let _ = a4; let _ = a5;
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
        OP_SEND | OP_SENDV | OP_SEND_CAPS => {
            // seL4 Send: a0 = endpoint capability CPtr; the message (msgInfo,
            // MRs, extraCaps) comes from the caller's IPC buffer.
            let (eid, badge) = match ep_cptr(tid, a0, crate::cap::Rights::WRITE) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            sched::send_words_badged(tid, eid, badge, m);
            0
        }
        OP_RECVV => {
            // seL4 Recv: a0 = endpoint capability CPtr; the message is written
            // into the caller's IPC buffer (msgInfo word 0, MRs word 2, badge 22).
            let (eid, _) = match ep_cptr(tid, a0, crate::cap::Rights::READ) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            ipc_clear_recv_caps(tid);
            let r = sched::recv_words(tid, eid, sched::MSG_WORDS);
            if is_err(r) { return Some(r); }
            let mut m = sched::Msg::empty();
            sched::recv_message(tid, &mut m);
            if let Err(e) = ipc_store_msg(tid, &m, sched::MSG_WORDS, false) { return Some(e); }
            0
        }
        OP_RECVV_NB => {
            // Non-blocking receive attempt: a0 = endpoint CPtr. Returns 1 if a
            // message was delivered into the IPC buffer, 0 if none.
            let (eid, _) = match ep_cptr(tid, a0, crate::cap::Rights::READ) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            ipc_clear_recv_caps(tid);
            let mut m = sched::Msg::empty();
            let n = sched::try_recv_words(tid, eid, &mut m, sched::MSG_WORDS);
            if n == 0 { return Some(0); }
            if let Err(e) = ipc_store_msg(tid, &m, sched::MSG_WORDS, false) { return Some(e); }
            1
        }
        OP_CALL | OP_CALLV => {
            // seL4 Call: a0 = endpoint CPtr; message from the IPC buffer; the
            // reply message is written back into the IPC buffer. Returns 0 on
            // success, or a tagged error (ERR_PEER_DIED / ...).
            let (eid, badge) = match ep_cptr(tid, a0, crate::cap::Rights::WRITE) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            ipc_clear_recv_caps(tid);
            let r = sched::call_expect_timeout_badged(tid, eid, badge, 0, m, sched::MSG_WORDS, 0);
            if is_err(r) { return Some(r); }
            let mut rm = sched::Msg::empty();
            sched::recv_message(tid, &mut rm);
            if let Err(e) = ipc_store_msg(tid, &rm, sched::MSG_WORDS, false) { return Some(e); }
            0
        }
        OP_CALL_TIMEOUT => {
            // seL4 Call with a deadline: a0 = endpoint CPtr, a1 = timeout ticks.
            let (eid, badge) = match ep_cptr(tid, a0, crate::cap::Rights::WRITE) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            ipc_clear_recv_caps(tid);
            let r = sched::call_expect_timeout_badged(tid, eid, badge, 0, m, sched::MSG_WORDS, a1);
            if is_err(r) { return Some(r); }
            let mut rm = sched::Msg::empty();
            sched::recv_message(tid, &mut rm);
            if let Err(e) = ipc_store_msg(tid, &rm, sched::MSG_WORDS, false) { return Some(e); }
            0
        }
        OP_REPLY_RECV => {
            // seL4 ReplyRecv: reply with the message in the IPC buffer, then
            // block receiving the next message on a0 (endpoint CPtr) into it.
            let (eid, _) = match ep_cptr(tid, a0, crate::cap::Rights::READ) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            ipc_clear_recv_caps(tid);
            let r = sched::reply_recv_msg(tid, eid, m, sched::MSG_WORDS);
            if is_err(r) { return Some(r); }
            let mut rm = sched::Msg::empty();
            sched::recv_message(tid, &mut rm);
            if let Err(e) = ipc_store_msg(tid, &rm, sched::MSG_WORDS, false) { return Some(e); }
            0
        }
        OP_REPLY_RECV_REGS => {
            // a0 = recv endpoint CPtr, a1 = regs ptr, a2 = regs count (<= TRAP_WORDS).
            // Write the replied task's TCB registers, reply with the IPC-buffer
            // message, then receive the next message on a0 into the IPC buffer.
            let (eid, _) = match ep_cptr(tid, a0, crate::cap::Rights::READ) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let regs_n = (a2 as usize).min(crate::arch::TRAP_WORDS);
            if a1 != 0 && regs_n > 0 {
                let mut regs = [0u64; crate::arch::TRAP_WORDS];
                if !read_user_words(tid, a1, regs_n, &mut regs[..regs_n]) { return Some(ERR_FAILED_LOOKUP); }
                let target = { sched::task_mut_ref(tid).pending_reply_to };
                if target >= 0 {
                    if !sched::write_delegated_frame(target as usize, &regs[..regs_n], regs_n) {
                        return Some(ERR_INVALID_CAPABILITY);
                    }
                }
            }
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            ipc_clear_recv_caps(tid);
            let r = sched::reply_recv_msg(tid, eid, m, sched::MSG_WORDS);
            if is_err(r) { return Some(r); }
            let mut rm = sched::Msg::empty();
            sched::recv_message(tid, &mut rm);
            if let Err(e) = ipc_store_msg(tid, &rm, sched::MSG_WORDS, false) { return Some(e); }
            0
        }
        OP_REPLY => {
            // seL4 Reply: reply to the caller of the last Call with the message
            // in the caller's IPC buffer, via the kernel one-shot reply binding.
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            if sched::reply_msg(tid, m) { 0 } else { ERR_INVALID_STATE }
        }
        OP_REPLY_CAP => {
            // a0 = Reply cap CPtr in the caller's CSpace (or in the CSpace of
            // the task named by a1, when a1 != 0: the reply cap is used by the
            // task that owns it). The reply message comes from the caller's IPC
            // buffer. Validates the still-pending Call (same caller+seq) and
            // consumes the Reply object (one-shot).
            let owner = if a1 != 0 && (a1 as usize) < sched::MAX_TASKS { a1 as usize } else { tid };
            match cptr_cap_in(owner, a0) {
                Some((_, c)) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Reply(rid) => {
                        let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
                        if sched::reply_via_obj_msg(tid, rid, m) { 0 } else { ERR_INVALID_STATE }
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
                            || c.rights.contains(crate::cap::Rights::GRANT) =>
                    {
                        crate::object::try_consume(id).unwrap_or(0)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_EP_NB_SEND => {
            // seL4 NBSend (invoked on an Endpoint cap): message from the IPC
            // buffer; delivered only if a receiver is already waiting. Returns 0
            // on delivery, 1 if not delivered (never queued).
            let (eid, badge) = match ep_cptr(tid, a0, crate::cap::Rights::WRITE) {
                Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let m = match ipc_load_msg(tid) { Ok(m) => m, Err(e) => return Some(e) };
            if sched::nb_send_badged(tid, eid, badge, m) { 0 } else { 1 }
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
