//! Object subsystem: notification (seL4 Notification object).
#![allow(dead_code)]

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
    match ntfn_state_mut(e).state {
        NTFN_IDLE => {
            let tcb = ntfn_state_mut(e).bound_tcb;
            if tcb >= 0 {
                if crate::sched::notification_wake_bound(tcb as usize, id, badge) {
                    return true;
                }
            }
            ntfn_state_mut(e).state = NTFN_ACTIVE;
            ntfn_state_mut(e).badge = badge;
            true
        }
        NTFN_WAITING => {
            if let Some(tid) = ntfn_state_mut(e).q.pop() {
                crate::sched::clear_queue_slot_pub(tid, false);
                crate::sched::notification_deliver_wake(tid, id, badge);
                if ntfn_state_mut(e).q.head() == 0 { ntfn_state_mut(e).state = NTFN_IDLE; }
                return true;
            }
            ntfn_state_mut(e).state = NTFN_IDLE;
            true
        }
        NTFN_ACTIVE => {
            ntfn_state_mut(e).badge |= badge;
            true
        }
        _ => false,
    }
}

/// Wake the bound TCB if it is blocked on receive (seL4 sendSignal idle case).
pub fn notification_bound_take(id: u64) -> Option<(i32, u64)> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification || ntfn_state_mut(e).state != NTFN_ACTIVE { return None; }
    let b = ntfn_state_mut(e).badge;
    ntfn_state_mut(e).badge = 0;
    ntfn_state_mut(e).state = NTFN_IDLE;
    Some((ntfn_state_mut(e).bound_tcb, b))
}

pub fn notification_state(id: u64) -> u8 {
    let _l = NOTIFY_LOCK.lock();
    entry(id).map(|e| ntfn_state_mut(e).state).unwrap_or(0)
}

pub fn notification_set_waiting(id: u64, tid: usize) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            ntfn_state_mut(e).state = NTFN_WAITING;
            ntfn_state_mut(e).q.push(tid);
        }
    }
}

pub fn notification_remove_waiter(id: u64, tid: usize) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            ntfn_state_mut(e).q.remove(tid);
            if ntfn_state_mut(e).q.head() == 0 && ntfn_state_mut(e).state == NTFN_WAITING { ntfn_state_mut(e).state = NTFN_IDLE; }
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
                        && ntfn_state_mut(&mut (*objs())[i]).bound_tcb == tid
                        && crate::object::obj_id_at(i) != notif_id
                    {
                        return false;
                    }
                }
            }
            ntfn_state_mut(e).bound_tcb = tid;
            true
        }
        _ => false,
    }
}

pub fn notification_unbind_tcb(notif_id: u64) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(notif_id) {
        if e.ty == ObjType::Notification { ntfn_state_mut(e).bound_tcb = -1; }
    }
}

/// True when the notification has waiting receiver threads (seL4 bind check).
pub fn notification_has_waiters(notif_id: u64) -> bool {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => ntfn_state_mut(e).q.head() != 0,
        _ => false,
    }
}

pub fn notification_bound_tcb(notif_id: u64) -> i32 {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => ntfn_state_mut(e).bound_tcb,
        _ => -1,
    }
}

pub fn notification_set_sc(notif_id: u64, sc: u64) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(notif_id) {
        if e.ty == ObjType::Notification { ntfn_state_mut(e).sc = sc; }
    }
}

pub fn notification_sc(notif_id: u64) -> u64 {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => ntfn_state_mut(e).sc,
        _ => 0,
    }
}

/// Read `ntfn_sc` without taking NOTIFY_LOCK: used from notification wake
/// paths that are already called while NOTIFY_LOCK is held (notify_signal).
pub fn notification_sc_unlocked(notif_id: u64) -> u64 {
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => ntfn_state_mut(e).sc,
        _ => 0,
    }
}

/// Take the active badge word (non-blocking wait) and return to Idle.
pub fn notification_take_active(id: u64) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification { return None; }
    if ntfn_state_mut(e).state != NTFN_ACTIVE { return None; }
    let b = ntfn_state_mut(e).badge;
    ntfn_state_mut(e).badge = 0;
    ntfn_state_mut(e).state = NTFN_IDLE;
    Some(b)
}

/// seL4 `intStateIRQTable`: the IRQ handler capability/object itself is the
/// source of truth (an IRQ is active iff a live IrqHandler object exists for
/// it). Only the kernel-reserved lines need extra state (IRQReserved=2).
static IRQ_RESERVED: [core::sync::atomic::AtomicBool; 256] =
    [const { core::sync::atomic::AtomicBool::new(false) }; 256];

pub fn irq_reserve_timer(irq: u8) {
    IRQ_RESERVED[irq as usize].store(true, core::sync::atomic::Ordering::Release);
}
pub fn irq_is_reserved(irq: u8) -> bool {
    IRQ_RESERVED[irq as usize].load(core::sync::atomic::Ordering::Acquire)
}

/// seL4 `isIRQActive(irq)`: true when an IRQ handler object owns the line.
pub fn irq_is_active(irq: u8) -> bool {
    irq_is_reserved(irq) || irq_handler_for(irq).is_some()
}

/// seL4 `deletedIRQHandler`: an IRQ returns to Inactive when its handler
/// object is finalised; the handler object's own state is finalised there, so
/// this hook only exists for call sites that destroy an IRQ outside the object.
pub fn irq_set_active(irq: u8, active: bool) {
    if !active && !irq_is_reserved(irq) {
        // No separate table to maintain: irq_is_active derives from live
        // IrqHandler objects, which destroy() clears.
        let _ = irq;
    }
}

/// Live IrqHandler object id owning line `irq`.
pub fn irq_handler_for(irq: u8) -> Option<u64> {
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::IrqHandler && e.irq_h.irq == irq {
            return Some(crate::object::obj_id_at(i));
        }
    }
    None
}

pub fn create_irq_handler(irq: u8) -> Option<u64> {
    if irq_is_active(irq) { return None; }
    let id = create(ObjType::IrqHandler)?;
    let i = idx(id)?;
    (*objs())[i].irq_h.irq = irq;
    (*objs())[i].irq_h.active = true;
    Some(id)
}

pub fn irq_of_handler(id: u64) -> u8 {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => (*objs())[i].irq_h.irq,
        _ => 255,
    }
}

pub fn set_irq_handler_trigger(id: u64, trigger: bool) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler {
            (*objs())[i].irq_h.trigger = trigger;
            #[cfg(target_arch = "aarch64")]
            { let irq = (*objs())[i].irq_h.irq as u32; let _ = crate::arch::aarch64::timer::gic_set_trigger(irq, trigger); }
            #[cfg(target_arch = "riscv64")]
            { let irq = (*objs())[i].irq_h.irq as u32; let _ = crate::arch::riscv64::plic::set_trigger(irq, trigger); }
        }
    }
}

pub fn set_irq_handler_pin(id: u64, ioapic: u8, pin: u8) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler {
            (*objs())[i].irq_h.ioapic = ioapic;
            (*objs())[i].irq_h.pin = pin;
        }
    }
}
pub fn irq_handler_pin(id: u64) -> Option<(u8, u8)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => {
            let e = &(*objs())[i];
            if e.irq_h.ioapic != 255 && e.irq_h.pin != 255 { Some((e.irq_h.ioapic, e.irq_h.pin)) } else { None }
        }
        _ => None,
    }
}
pub fn irq_handler_active(id: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => (*objs())[i].irq_h.active,
        _ => false,
    }
}

pub fn set_irq_handler_active(id: u64, active: bool) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler { (*objs())[i].irq_h.active = active; }
    }
}

pub fn bind_irq_via_handler(handler_id: u64, notif_id: u64) -> bool {
    let irq = irq_of_handler(handler_id);
    if irq == 255 { return false; }
    match idx(notif_id) {
        Some(ni) if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Notification => {
            for i in 0..objs().len() {
                if i != ni && (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                    && (*objs())[i].irq_h.irq == irq
                {
                    (*objs())[i].irq_h.irq = 255;
                }
            }
            (*objs())[ni].irq_h.irq = irq;
            true
        }
        _ => false,
    }
}

pub fn unbind_notification_irq(notif_id: u64) -> bool {
    match idx(notif_id) {
        Some(ni) if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Notification => {
            (*objs())[ni].irq_h.irq = 255;
            true
        }
        _ => false,
    }
}

pub fn notification_for_irq(irq: u8) -> Option<u64> {
    for i in 0..objs().len() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification && (*objs())[i].irq_h.irq == irq {
            return Some(crate::object::obj_id_at(i));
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
            e.irq_h.bus = bus; e.irq_h.dev = dev; e.irq_h.func = func; e.irq_h.handle = handle;
        }
    }
}
pub fn irq_handler_msi(id: u64) -> Option<(u8, u8, u8, u8)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler => {
            let e = &(*objs())[i];
            Some((e.irq_h.bus, e.irq_h.dev, e.irq_h.func, e.irq_h.handle))
        }
        _ => None,
    }
}
