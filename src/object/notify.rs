//! Object subsystem: notify.

use super::*;

/// Create a notification object; returns its id.
pub fn create_notification() -> Option<u64> {
    let id = create(ObjType::Notification)?;
    Some(id)
}

/// Leaf lock serializing notification `pending`/`waiter`/`bound_tcb` access.
/// Callers may hold SCHED/BKL while taking it (lock order: SCHED/BKL ->
/// NOTIFY); it never takes any other lock, so it cannot deadlock. Without it,
/// `pending |= bits` in notify_bits and `let p = pending; pending = 0` in
/// try_consume are unlocked read-modify-writes: on SMP a parent polling
/// NOTIFY_TRY can clear a bit the event source just set, or race a signal from
/// another core (lost wakeup / lost notification).
pub(crate) static NOTIFY_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

/// Signal a notification with bit `bits` (seL4-style: bits OR into the pending
/// word). Defaults to bit 0 for IRQ/tick signalling. Returns the waiter to wake.
pub fn notify_bits(id: u64, bits: u64) -> Option<usize> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification {
        return None;
    }
    // OR the new bits into the pending word; they accumulate until consumed.
    e.pending |= bits;
    if e.waiter >= 0 {
        // Wake the waiter; the wait will atomically take the whole pending word.
        let w = e.waiter as usize;
        e.waiter = -1;
        return Some(w);
    }
    // Bound-TCB notification (seL4 Notification_Bind): a signal wakes the bound
    // TCB directly even if it registered no waiter (the pending bits stay set
    // for the task to consume on its next wait/notify_try).
    if e.bound_tcb >= 0 {
        let w = e.bound_tcb as usize;
        return Some(w);
    }
    None
}

/// Bind (or unbind, tid < 0) a TCB to a Notification object.
pub fn bind_notification_tcb(notif_id: u64, tid: i16) -> bool {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => {
            // seL4 TCB_BindNotification: a TCB has at most ONE bound
            // notification. Binding this notification to `tid` first unbinds any
            // other notification currently bound to `tid` (and a notification is
            // bound to at most one TCB, which the single bound_tcb field already
            // enforces per notification).
            if tid >= 0 {
                 {
                    for i in 0..objs().len() {
                        if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                            && (*objs())[i].bound_tcb == tid
                            && OBJ_ID_BASE + (i as u64) + 1 != notif_id
                        {
                            (*objs())[i].bound_tcb = -1;
                        }
                    }
                }
            }
            e.bound_tcb = tid;
            true
        }
        _ => false,
    }
}

/// The notification currently bound to TCB `tid` (if any) — diagnostic/invariant.
pub fn notification_bound_to(tid: i16) -> Option<u64> {
    if tid < 0 { return None; }
    let _l = NOTIFY_LOCK.lock();
     {
        for i in 0..objs().len() {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                && (*objs())[i].bound_tcb == tid
            {
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Signal bit 0 (the default notification bit).
pub fn notify(id: u64) -> Option<usize> {
    notify_bits(id, 1)
}

/// Atomically take (return + clear) the pending signal word (non-blocking).
pub fn try_consume(id: u64) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            let p = e.pending;
            e.pending = 0;
            return Some(p);
        }
    }
    None
}

/// Like `try_consume`, but only returns Some when at least one bit was pending
/// (so a blocking wait blocks when nothing is signalled yet).
pub fn try_consume_nonzero(id: u64) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification && e.pending != 0 {
            let p = e.pending;
            e.pending = 0;
            return Some(p);
        }
    }
    None
}

/// Create an IRQHandler object for IRQ line `irq` (seL4 IRQControl_Get).
pub fn create_irq_handler(irq: u8) -> Option<u64> {
    let id = create(ObjType::IrqHandler)?;
    let i = idx(id)?;
     {
        (*objs())[i].irq = irq;
        (*objs())[i].waiter = -1;
        (*objs())[i].bound_tcb = -1;
    }
    Some(id)
}

/// The IRQ line an IRQHandler object controls (255 if not a live handler).
pub fn irq_of_handler(id: u64) -> u8 {
    match idx(id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler { (*objs())[i].irq } else { 255 }
        },
        None => 255,
    }
}

/// Bind a Notification object to the IRQ line of an IRQHandler object (seL4
/// IRQHandler_SetNotification — the handler capability authorizes the binding).
/// Any previous notification on that IRQ is detached; returns true on success.
pub fn bind_irq_via_handler(handler_id: u64, notif_id: u64) -> bool {
    let irq = irq_of_handler(handler_id);
    if irq == 255 { return false; }
    match idx(notif_id) {
        Some(ni) =>  {
            if !(*objs())[ni].live || (*objs())[ni].ty != ObjType::Notification { return false; }
            // Detach any other notification already bound to this IRQ.
            for i in 0..objs().len() {
                if i != ni && (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                    && (*objs())[i].irq == irq
                {
                    (*objs())[i].irq = 255;
                }
            }
            (*objs())[ni].irq = irq;
            true
        },
        None => false,
    }
}

/// Unbind a Notification from its IRQ (seL4 IRQHandler_UnbindNotification).
pub fn unbind_notification_irq(notif_id: u64) -> bool {
    match idx(notif_id) {
        Some(ni) =>  {
            if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Notification {
                (*objs())[ni].irq = 255;
                true
            } else { false }
        },
        None => false,
    }
}

/// Atomically either consume pending bits (return Some(bits)) or register `tid`
/// as the waiter (-1 on no pending). Both happen under NOTIFY_LOCK, closing the
/// lost-wakeup race where a signal arriving between `try_consume_nonzero` and
/// `set_waiter` set pending without a waiter (the waiter then blocked forever
/// until another signal arrived). Returns None if the object is not a live
/// Notification.
pub fn wait_or_consume(id: u64, tid: i16) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification { return None; }
    if e.pending != 0 {
        let p = e.pending;
        e.pending = 0;
        // We consumed bits, so we will not block; make sure no stale waiter is
        // left behind for this task.
        if e.waiter == tid { e.waiter = -1; }
        return Some(p);
    }
    e.waiter = tid;
    Some(0)
}

/// Register `tid` as the waiter (-1 to clear). Used when blocking on notify.
pub fn set_waiter(id: u64, tid: i16) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            e.waiter = tid;
        }
    }
}

/// Clear the registered waiter if it is still `tid` (a task that woke
/// spuriously / was killed must not leave a stale waiter registered).
pub fn clear_waiter_if(id: u64, tid: i16) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification && e.waiter == tid {
            e.waiter = -1;
        }
    }
}

/// Bind IRQ `irq` to notification `id`. Returns true on success.
/// Find the notification object bound to `irq` (for IRQ delivery in the kernel).
pub fn notification_for_irq(irq: u8) -> Option<u64> {
     {
        for i in 0..objs().len() {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification && (*objs())[i].irq == irq {
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}
