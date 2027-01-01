//! Object subsystem: notification (seL4 Notification object).
#![allow(dead_code)]

use super::*;
use crate::sync::SyncCell;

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

/// Fastpath view of a notification (called with NOTIFY_LOCK held):
/// `(state, bound_tcb, wait-queue head tid (0 if empty))`.
#[inline(always)]
pub(crate) fn fastpath_ntfn_snapshot(id: u64) -> Option<(u8, i32, usize)> {
    let e = entry(id)?;
    if e.ty != ObjType::Notification { return None; }
    let st = ntfn_state_mut(e);
    let head = match st.q.head() { 0 => 0usize, h => (h - 1) as usize };
    Some((st.state, st.bound_tcb, head))
}

/// Fastpath Waiting case: remove the head waiter `tid` from the notification
/// queue. Returns true when the queue became empty (caller sets Idle).
#[inline(always)]
pub(crate) fn fastpath_ntfn_pop_head(id: u64, tid: usize) -> bool {
    match entry(id) {
        Some(e) => {
            let st = ntfn_state_mut(e);
            st.q.remove(tid);
            st.q.head() == 0
        }
        None => false,
    }
}

#[inline(always)]
pub(crate) fn fastpath_ntfn_set_idle(id: u64) {
    if let Some(e) = entry(id) { ntfn_state_mut(e).state = NTFN_IDLE; }
}

/// Fastpath Active case: OR the badge into the pending identifier.
#[inline(always)]
pub(crate) fn fastpath_ntfn_or_active(id: u64, badge: u64) {
    if let Some(e) = entry(id) { ntfn_state_mut(e).badge |= badge; }
}

/// Fastpath Idle case: publish the badge as active.
#[inline(always)]
pub(crate) fn fastpath_ntfn_set_active(id: u64, badge: u64) {
    if let Some(e) = entry(id) {
        let st = ntfn_state_mut(e);
        st.state = NTFN_ACTIVE;
        st.badge = badge;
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

/// Read a notification's state without taking NOTIFY_LOCK (the fastpaths call
/// this on every IPC to test for a pending bound notification). The state
/// byte is only ever written under NOTIFY_LOCK with interrupts disabled, so a
/// plain volatile read is sufficient for the fastpath's conservative check.
#[inline(always)]
/// True when `id` is a live Notification object (extension timer check).
pub fn notification_exists(id: u64) -> bool {
    let _l = NOTIFY_LOCK.lock();
    match entry(id) { Some(e) => e.ty == ObjType::Notification, None => false }
}

pub fn notification_state(id: u64) -> u8 {
    let Some(e) = entry(id) else { return 0 };
    unsafe { core::ptr::read_volatile(&raw const ntfn_state_mut(e).state) }
}

/// seL4 `receiveSignal` atomic wait: under NOTIFY_LOCK, if the notification
/// is ACTIVE the pending badge is consumed and `None` is returned (the
/// caller is woken immediately); otherwise the notification becomes WAITING
/// and `tid` is queued. Doing the check and the queue insertion under one
/// lock is required: a signal (e.g. the notification timer ISR on another
/// core) arriving between a lock-free state check and the queue push would
/// be overwritten by NTFN_WAITING and the waiter would sleep forever.
pub fn notification_try_wait(id: u64, tid: usize) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    let Some(e) = entry(id) else { return Some(0) };
    if e.ty != ObjType::Notification { return Some(0); }
    if ntfn_state_mut(e).state == NTFN_ACTIVE {
        let b = ntfn_state_mut(e).badge;
        ntfn_state_mut(e).badge = 0;
        ntfn_state_mut(e).state = NTFN_IDLE;
        return Some(b);
    }
    ntfn_state_mut(e).state = NTFN_WAITING;
    ntfn_state_mut(e).q.push(tid);
    None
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
                for i in crate::object::live_entry_addrs() {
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

/// seL4 `intStateIRQTable` / `x86KSIRQState[]`: IRQ state is kernel-global
/// (indexed by IRQ line), not per-object memory: which IrqHandler object owns
/// the line, the bound notification, routing (IOAPIC pin / MSI metadata) and
/// the trigger mode. An IRQ is active iff a live handler object owns it; only
/// the kernel-reserved lines need extra state (IRQReserved=2).
#[derive(Clone, Copy)]
pub(crate) struct IrqState {
    pub irq: u8,
    pub active: bool,
    pub ioapic: u8,
    pub pin: u8,
    pub trigger: bool,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub handle: u8,
    pub handler_obj: u64,
    pub notif: u64,
}
impl IrqState {
    const fn new(irq: u8) -> Self {
        IrqState { irq, active: false, ioapic: 255, pin: 255, trigger: false,
            bus: 0, dev: 0, func: 0, handle: 0, handler_obj: 0, notif: 0 }
    }
}

const IRQ_NONE: u8 = 255;

static IRQ_TABLE: crate::sync::SyncCell<[IrqState; 256]> =
    crate::sync::SyncCell::new([const { IrqState::new(IRQ_NONE) }; 256]);

#[inline]
pub(crate) fn irq_state_mut(irq: u8) -> &'static mut IrqState {
    unsafe { &mut (*IRQ_TABLE.get())[irq as usize] }
}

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
/// object is finalised.
pub fn irq_set_active(irq: u8, active: bool) {
    if !active && !irq_is_reserved(irq) {
        let _ = irq;
    }
}

/// Live IrqHandler object id owning line `irq`.
pub fn irq_handler_for(irq: u8) -> Option<u64> {
    let id = irq_state_mut(irq).handler_obj;
    if id != 0 { Some(id) } else { None }
}

pub fn create_irq_handler(irq: u8) -> Option<u64> {
    if irq == 0 || irq_is_active(irq) { return None; }
    // seL4 irq_handler_cap names the IRQ line itself (no separate object);
    // the line doubles as the handler object id (irq 0 is irqInvalid).
    let id = irq as u64;
    let st = irq_state_mut(irq);
    st.irq = irq;
    st.active = true;
    st.handler_obj = id;
    st.notif = 0;
    Some(id)
}

/// IRQ line whose handler object is `id` (seL4 `irq_handler_cap` carries the
/// line; easyos resolves it from the kernel-global IRQ table).
pub fn irq_of_handler(id: u64) -> u8 {
    if id == 0 { return IRQ_NONE; }
    // seL4 irq_handler_cap names the IRQ line; easyos's handler object id is
    // the line number itself (create_irq_handler), so resolve it directly.
    let irq = id as usize;
    if irq < 256 {
        let st = unsafe { &(*IRQ_TABLE.get())[irq] };
        if st.handler_obj == id { return st.irq; }
    }
    IRQ_NONE
}

pub fn set_irq_handler_trigger(id: u64, trigger: bool) {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return; }
    irq_state_mut(irq).trigger = trigger;
    #[cfg(target_arch = "aarch64")]
    { let _ = crate::arch::aarch64::timer::gic_set_trigger(irq as u32, trigger); }
    #[cfg(target_arch = "riscv64")]
    { let _ = crate::arch::riscv64::plic::set_trigger(irq as u32, trigger); }
}

pub fn set_irq_handler_pin(id: u64, ioapic: u8, pin: u8) {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return; }
    let st = irq_state_mut(irq);
    st.ioapic = ioapic;
    st.pin = pin;
}
pub fn irq_handler_pin(id: u64) -> Option<(u8, u8)> {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return None; }
    let st = irq_state_mut(irq);
    if st.ioapic != 255 && st.pin != 255 { Some((st.ioapic, st.pin)) } else { None }
}
pub fn irq_handler_active(id: u64) -> bool {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { false } else { irq_state_mut(irq).active }
}

pub fn set_irq_handler_active(id: u64, active: bool) {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return; }
    irq_state_mut(irq).active = active;
}

pub fn bind_irq_via_handler(handler_id: u64, notif_id: u64) -> bool {
    let irq = irq_of_handler(handler_id);
    if irq == IRQ_NONE { return false; }
    // seL4: the IRQ handler's notification slot holds one cap; rebinding
    // replaces any previous notification for this line.
    let st = irq_state_mut(irq);
    st.notif = notif_id;
    if let Some(e) = entry(notif_id) {
        if e.ty == ObjType::Notification { ntfn_state_mut(e).irq = irq; }
    }
    true
}

pub fn unbind_notification_irq(notif_id: u64) -> bool {
    // seL4 has a single IRQHandler object per line; a notification bound to an
    // IRQ line remembers the line in its NtfnState so teardown clears that one
    // line instead of scanning the 256-entry IRQ table.
    let mut found = false;
    if let Some(e) = entry(notif_id) {
        if e.ty == ObjType::Notification {
            let st = ntfn_state_mut(e);
            let irq = st.irq as usize;
            if irq < 256 {
                let is = unsafe { &mut (*IRQ_TABLE.get())[irq] };
                if is.notif == notif_id { is.notif = 0; found = true; }
            }
            st.irq = 0xff;
        }
    }
    found
}

pub fn notification_for_irq(irq: u8) -> Option<u64> {
    let n = irq_state_mut(irq).notif;
    if n != 0 { Some(n) } else { None }
}

/// Signal notification `id` with bit 1 (arch IRQ entry helper).
pub fn notify(id: u64) -> bool {
    notify_signal(id, 1)
}

pub fn set_irq_handler_msi(id: u64, bus: u8, dev: u8, func: u8, handle: u8) {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return; }
    let st = irq_state_mut(irq);
    st.bus = bus; st.dev = dev; st.func = func; st.handle = handle;
}
pub fn irq_handler_msi(id: u64) -> Option<(u8, u8, u8, u8)> {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return None; }
    let st = irq_state_mut(irq);
    Some((st.bus, st.dev, st.func, st.handle))
}

/// seL4 `deletedIRQHandler`: clear the kernel-global IRQ state when the
/// handler object is destroyed (line becomes free, notification unbound).
pub fn irq_clear_handler(id: u64) -> bool {
    let irq = irq_of_handler(id);
    if irq == IRQ_NONE { return false; }
    let st = irq_state_mut(irq);
    st.handler_obj = 0;
    st.notif = 0;
    st.active = false;
    st.ioapic = 255; st.pin = 255;
    true
}

// ---- easyos extension P1-2: per-Notification one-shot timer ----
// One arm per Notification object (keyed by the Notification object id): a
// later arm replaces the previous deadline, and the arm is removed when the
// timer fires or the Notification is destroyed. The list grows with the
// number of armed Notification objects (no fixed kernel pool to exhaust).

struct TimerArm { id: u64, deadline: u64, badge: u64 }

static TIMER_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();
static TIMER_ARMS: SyncCell<alloc::vec::Vec<TimerArm>> = SyncCell::new(alloc::vec::Vec::new());

#[inline(always)]
fn timer_arms() -> &'static mut alloc::vec::Vec<TimerArm> {
    unsafe { &mut *TIMER_ARMS.get() }
}

/// Arm (or replace) `id`'s timer. `deadline == 0` cancels. Returns false when
/// `id` is not a live Notification.
pub fn notification_arm_timer(id: u64, deadline: u64, badge: u64) -> bool {
    {
        let _l = NOTIFY_LOCK.lock();
        match entry(id) { Some(e) if e.ty == ObjType::Notification => {}, _ => return false }
    }
    let _l = TIMER_LOCK.lock();
    let arms = timer_arms();
    if let Some(pos) = arms.iter().position(|a| a.id == id) {
        if deadline == 0 { arms.swap_remove(pos); }
        else { arms[pos].deadline = deadline; arms[pos].badge = badge; }
        return true;
    }
    if deadline != 0 {
        if arms.len() >= crate::extension::timer_notify::MAX_TIMERS { return false; }
        arms.push(TimerArm { id, deadline, badge });
    }
    true
}

pub fn notification_cancel_timer(id: u64) -> bool {
    let _l = TIMER_LOCK.lock();
    let arms = timer_arms();
    if let Some(pos) = arms.iter().position(|a| a.id == id) {
        arms.swap_remove(pos);
    }
    true
}

/// Armed deadline of `id` (0 when none).
pub fn notification_timer_deadline(id: u64) -> u64 {
    let _l = TIMER_LOCK.lock();
    timer_arms().iter().find(|a| a.id == id).map(|a| a.deadline).unwrap_or(0)
}

/// Earliest armed deadline across all notifications (0 when none).
pub fn notification_earliest_deadline() -> u64 {
    let _l = TIMER_LOCK.lock();
    let mut best = 0u64;
    for a in timer_arms().iter() {
        if a.deadline != 0 && (best == 0 || a.deadline < best) { best = a.deadline; }
    }
    best
}

/// Take all notifications whose timer deadline is `<= now`: returns up to 16
/// (id, badge) pairs and removes those arms. Called from the timer ISR;
/// signalling happens after the lock is released.
pub fn notification_take_due_timers(now: u64) -> [(u64, u64); 16] {
    let mut out = [(0u64, 0u64); 16];
    let mut n = 0usize;
    let _l = TIMER_LOCK.lock();
    let arms = timer_arms();
    let mut i = 0usize;
    while i < arms.len() {
        if n < out.len() && arms[i].deadline != 0 && arms[i].deadline <= now {
            out[n] = (arms[i].id, arms[i].badge);
            n += 1;
            arms.swap_remove(i);
        } else {
            i += 1;
        }
    }
    out
}
