//! Object subsystem: notification (seL4 Notification object).

use super::*;

pub(crate) static NOTIFY_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

pub const NTFN_IDLE: u8 = 0;
pub const NTFN_WAITING: u8 = 1;
pub const NTFN_ACTIVE: u8 = 2;

/// Signal a notification with an explicit badge (seL4 `sendSignal`).
/// Returns true if a waiter / bound TCB was made runnable or state updated.
pub fn notify_signal(id: u64, badge: u64) -> bool {
    let _l = NOTIFY_LOCK.lock();
    let e = match entry(id) { Some(e) if e.ty == ObjType::Notification => e, _ => return false };
    match e.ntfn_state {
        NTFN_IDLE => {
            let tcb = e.bound_tcb;
            if tcb >= 0 {
                if crate::sched::notification_wake_bound(tcb as usize, id, badge) {
                    return true;
                }
            }
            e.ntfn_state = NTFN_ACTIVE;
            e.badge = badge;
            true
        }
        NTFN_WAITING => {
            if let Some(tid) = e.ntfn_q.pop() {
                crate::sched::clear_queue_slot_pub(tid, false);
                crate::sched::notification_deliver_wake(tid, id, badge);
                if e.ntfn_q.head() == 0 { e.ntfn_state = NTFN_IDLE; }
                return true;
            }
            e.ntfn_state = NTFN_IDLE;
            true
        }
        NTFN_ACTIVE => {
            e.badge |= badge;
            true
        }
        _ => false,
    }
}

/// Wake the bound TCB if it is blocked on receive (seL4 sendSignal idle case).
pub fn notification_bound_take(id: u64) -> Option<(i32, u64)> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification || e.ntfn_state != NTFN_ACTIVE { return None; }
    let b = e.badge;
    e.badge = 0;
    e.ntfn_state = NTFN_IDLE;
    Some((e.bound_tcb, b))
}

pub fn notification_state(id: u64) -> u8 {
    let _l = NOTIFY_LOCK.lock();
    entry(id).map(|e| e.ntfn_state).unwrap_or(0)
}

pub fn notification_set_waiting(id: u64, tid: usize) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            e.ntfn_state = NTFN_WAITING;
            e.ntfn_q.push(tid);
        }
    }
}

pub fn notification_remove_waiter(id: u64, tid: usize) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            e.ntfn_q.remove(tid);
            if e.ntfn_q.head() == 0 && e.ntfn_state == NTFN_WAITING { e.ntfn_state = NTFN_IDLE; }
        }
    }
}

pub fn notification_bind_tcb(notif_id: u64, tid: i32) -> bool {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => {
            // seL4: a notification can only be bound to one TCB; never silently
            // steal the binding from another TCB/notification.
            if tid >= 0 {
                for i in 0..objs().len() {
                    if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                        && (*objs())[i].bound_tcb == tid
                        && OBJ_ID_BASE + (i as u64) + 1 != notif_id
                    {
                        return false;
                    }
                }
            }
            e.bound_tcb = tid;
            true
        }
        _ => false,
    }
}

pub fn notification_unbind_tcb(notif_id: u64) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(notif_id) {
        if e.ty == ObjType::Notification { e.bound_tcb = -1; }
    }
}

/// True when the notification has waiting receiver threads (seL4 bind check).
pub fn notification_has_waiters(notif_id: u64) -> bool {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => e.ntfn_q.head() != 0,
        _ => false,
    }
}

pub fn notification_bound_tcb(notif_id: u64) -> i32 {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => e.bound_tcb,
        _ => -1,
    }
}

pub fn notification_set_sc(notif_id: u64, sc: u64) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(notif_id) {
        if e.ty == ObjType::Notification { e.ntfn_sc = sc; }
    }
}

pub fn notification_sc(notif_id: u64) -> u64 {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => e.ntfn_sc,
        _ => 0,
    }
}

/// Take the active badge word (non-blocking wait) and return to Idle.
pub fn notification_take_active(id: u64) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification { return None; }
    if e.ntfn_state != NTFN_ACTIVE { return None; }
    let b = e.badge;
    e.badge = 0;
    e.ntfn_state = NTFN_IDLE;
    Some(b)
}

/// seL4 `intStateIRQTable`: 0 = inactive, 1 = signal (handler issued).
static IRQ_STATE: [core::sync::atomic::AtomicU8; 256] =
    [const { core::sync::atomic::AtomicU8::new(0) }; 256];

pub fn irq_is_active(irq: u8) -> bool {
    IRQ_STATE[irq as usize].load(core::sync::atomic::Ordering::Acquire) != 0
}
pub fn irq_set_active(irq: u8, active: bool) {
    IRQ_STATE[irq as usize].store(if active { 1 } else { 0 }, core::sync::atomic::Ordering::Release);
}
/// seL4 `setIRQState(IRQTimer, KERNEL_TIMER_IRQ)`: kernel timer lines stay
/// non-issuable (isIRQActive true -> IRQIssueIRQHandler returns RevokeFirst).
pub fn irq_reserve_timer(irq: u8) {
    IRQ_STATE[irq as usize].store(2, core::sync::atomic::Ordering::Release);
}

pub fn create_irq_handler(irq: u8) -> Option<u64> {
    let id = create(ObjType::IrqHandler)?;
    let i = idx(id)?;
    (*objs())[i].irq = irq;
    (*objs())[i].irq_active = true;
    irq_set_active(irq, true);
    Some(id)
}

pub fn irq_of_handler(id: u64) -> u8 {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => (*objs())[i].irq,
        _ => 255,
    }
}

pub fn set_irq_handler_trigger(id: u64, trigger: bool) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler {
            (*objs())[i].irq_trigger = trigger;
            #[cfg(target_arch = "aarch64")]
            { let irq = (*objs())[i].irq as u32; let _ = crate::arch::aarch64::timer::gic_set_trigger(irq, trigger); }
            #[cfg(target_arch = "riscv64")]
            { let irq = (*objs())[i].irq as u32; let _ = crate::arch::riscv64::plic::set_trigger(irq, trigger); }
        }
    }
}

pub fn set_irq_handler_pin(id: u64, ioapic: u8, pin: u8) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler {
            (*objs())[i].irq_ioapic = ioapic;
            (*objs())[i].irq_pin = pin;
        }
    }
}
pub fn irq_handler_pin(id: u64) -> Option<(u8, u8)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => {
            let e = &(*objs())[i];
            if e.irq_ioapic != 255 && e.irq_pin != 255 { Some((e.irq_ioapic, e.irq_pin)) } else { None }
        }
        _ => None,
    }
}
pub fn irq_handler_active(id: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => (*objs())[i].irq_active,
        _ => false,
    }
}

pub fn set_irq_handler_active(id: u64, active: bool) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler { (*objs())[i].irq_active = active; }
    }
}

pub fn bind_irq_via_handler(handler_id: u64, notif_id: u64) -> bool {
    let irq = irq_of_handler(handler_id);
    if irq == 255 { return false; }
    match idx(notif_id) {
        Some(ni) if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Notification => {
            for i in 0..objs().len() {
                if i != ni && (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                    && (*objs())[i].irq == irq
                {
                    (*objs())[i].irq = 255;
                }
            }
            (*objs())[ni].irq = irq;
            true
        }
        _ => false,
    }
}

pub fn unbind_notification_irq(notif_id: u64) -> bool {
    match idx(notif_id) {
        Some(ni) if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Notification => {
            (*objs())[ni].irq = 255;
            true
        }
        _ => false,
    }
}

pub fn notification_for_irq(irq: u8) -> Option<u64> {
    for i in 0..objs().len() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification && (*objs())[i].irq == irq {
            return Some(OBJ_ID_BASE + (i as u64) + 1);
        }
    }
    None
}

/// Signal notification `id` with bit 1 (arch IRQ entry helper).
pub fn notify(id: u64) -> bool {
    notify_signal(id, 1)
}

pub fn set_irq_handler_msi(id: u64, bus: u8, dev: u8, func: u8, handle: u8) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler {
            let e = &mut (*objs())[i];
            e.irq_bus = bus; e.irq_dev = dev; e.irq_func = func; e.irq_handle = handle;
        }
    }
}
pub fn irq_handler_msi(id: u64) -> Option<(u8, u8, u8, u8)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => {
            let e = &(*objs())[i];
            Some((e.irq_bus, e.irq_dev, e.irq_func, e.irq_handle))
        }
        _ => None,
    }
}
