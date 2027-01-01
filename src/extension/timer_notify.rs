//! P1-2: timer notification (easyos extension).
//!
//! seL4 has no user-accessible timer: the kernel timer IRQ is reserved and a
//! thread can only sleep by polling/yielding. The extension adds a one-shot
//! timer on a Notification object:
//!
//!   * syscall `SYS_EXT_NTFN_TIMEOUT` (cap = Notification cap with send right,
//!     MR0 = timeout in microseconds). Arms the notification to be signalled
//!     with badge bit 1 after `timeout_us`; a thread blocked in `Wait`/`Recv`
//!     on that notification wakes when the deadline passes. Calling again with
//!     a new timeout replaces the pending one; MR0 = 0 cancels it.
//!   * The notification's deadline is a kernel-counter deadline (like MCS
//!     `setDeadline`), so the timer ISR fires at the exact deadline when it is
//!     the earliest event; `next_interrupt_locked` folds the earliest armed
//!     notification deadline into the one-shot timer programming.
//!   * The timer ISR calls `fire_due(now)` which signals every notification
//!     whose deadline has passed (badge 1, seL4 `notify_signal`).
//!
//! This is an extension: the syscall number (`-1000`) and the deadline table
//! are not part of seL4; strict seL4 builds reject the syscall as unknown.

use core::sync::atomic::{AtomicU64, Ordering};

/// Extension syscall number (outside seL4's -1..-33 space).
pub const SYS_EXT_NTFN_TIMEOUT: i64 = -1000;

/// Maximum number of armed notifications (fixed kernel table, no allocation).
const MAX_TIMERS: usize = 32;

#[rustfmt::skip]
static TIMERS: [AtomicU64; MAX_TIMERS] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
/// Notification object ids for the armed slots (0 = free).
static IDS: [AtomicU64; MAX_TIMERS] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
/// Serialises arm/fire/cancel (all run with interrupts disabled or short).
static LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

/// Convert a microsecond timeout to a kernel-counter deadline (absolute).
/// Uses the hardware counter so sub-tick timeouts work; 0 means "now".
fn counter_deadline_us(timeout_us: u64) -> u64 {
    let hz = crate::clock::hz().max(1);
    let freq = crate::arch::counter_hz().max(1);
    let delta = ((timeout_us as u128 * freq as u128) / 1_000_000u128) as u64;
    crate::arch::counter().wrapping_add(delta.max(1))
}

/// Convert a kernel-counter deadline back to microseconds-from-now for
/// `next_interrupt_locked` (which works in ticks). Rounds up to at least 1 tick.
fn ticks_until(counter_deadline: u64) -> u64 {
    let now = crate::arch::counter();
    let hz = crate::clock::hz().max(1);
    let freq = crate::arch::counter_hz().max(1);
    if counter_deadline <= now { return 0; }
    let delta = (counter_deadline - now) as u128;
    let ticks = ((delta * hz as u128) + (freq as u128) - 1) / (freq as u128);
    (ticks as u64).max(1)
}

/// Arm (or re-arm) notification `ntfn_id` for `timeout_us` microseconds.
/// Returns 0 on success, SE_NOT_ENOUGH_MEMORY when the timer table is full,
/// SE_INVALID_CAPABILITY when the object is not a Notification.
pub fn arm(ntfn_id: u64, timeout_us: u64) -> u64 {
    if !super::ENABLED { return crate::abi::SE_ILLEGAL_OPERATION; }
    if ntfn_id == 0 || !crate::object::notification_exists(ntfn_id) {
        return crate::abi::SE_INVALID_CAPABILITY;
    }
    let _l = LOCK.lock();
    // Re-arm an existing slot for the same notification.
    for i in 0..MAX_TIMERS {
        if IDS[i].load(Ordering::Relaxed) == ntfn_id {
            if timeout_us == 0 {
                IDS[i].store(0, Ordering::Relaxed);
                TIMERS[i].store(0, Ordering::Relaxed);
            } else {
                TIMERS[i].store(counter_deadline_us(timeout_us), Ordering::Relaxed);
            }
            return 0;
        }
    }
    if timeout_us == 0 { return 0; }
    for i in 0..MAX_TIMERS {
        if IDS[i].load(Ordering::Relaxed) == 0 {
            // Reserve the slot for this notification before storing the deadline
            // so a concurrent fire_due never sees a deadline with no id.
            IDS[i].store(ntfn_id, Ordering::Relaxed);
            TIMERS[i].store(counter_deadline_us(timeout_us), Ordering::Relaxed);
            return 0;
        }
    }
    crate::abi::SE_NOT_ENOUGH_MEMORY
}

/// Cancel any timer armed on `ntfn_id` (called when the Notification is
/// destroyed so a stale id can never fire).
pub fn cancel(ntfn_id: u64) {
    if ntfn_id == 0 { return; }
    let _l = LOCK.lock();
    for i in 0..MAX_TIMERS {
        if IDS[i].load(Ordering::Relaxed) == ntfn_id {
            IDS[i].store(0, Ordering::Relaxed);
            TIMERS[i].store(0, Ordering::Relaxed);
        }
    }
}

/// Fire every armed notification whose deadline has passed. Returns true when
/// at least one notification was signalled. Called from the timer ISR.
pub fn fire_due(_now: u64) -> bool {
    if !super::ENABLED { return false; }
    let now = crate::arch::counter();
    // Collect due ids under the timer lock, then signal AFTER releasing it:
    // notify_signal takes NOTIFY_LOCK and the scheduler lock, and a cross-core
    // set_next_interrupt_locked holds the scheduler lock while calling
    // next_deadline() — never take the timer lock under the scheduler lock in
    // the ISR path.
    let mut due = [0u64; MAX_TIMERS];
    let mut ndue = 0usize;
    {
        let _l = LOCK.lock();
        for i in 0..MAX_TIMERS {
            let id = IDS[i].load(Ordering::Relaxed);
            if id == 0 { continue; }
            let dl = TIMERS[i].load(Ordering::Relaxed);
            if dl <= now {
                IDS[i].store(0, Ordering::Relaxed);
                TIMERS[i].store(0, Ordering::Relaxed);
                due[ndue] = id;
                ndue += 1;
            }
        }
    }
    let mut fired = false;
    for k in 0..ndue {
        if crate::object::notify_signal(due[k], 1) { fired = true; }
    }
    fired
}

/// Earliest armed deadline in ticks-from-now (for next_interrupt_locked), or
/// None when no notification timer is armed.
pub fn next_deadline() -> Option<u64> {
    if !super::ENABLED { return None; }
    // Lock-free scan: called under the scheduler lock from
    // set_next_interrupt_locked, so it must not take the timer lock. A racing
    // arm/fire only makes the returned deadline slightly stale, which is
    // harmless (the ISR re-checks fire_due, and arm() calls set_next_interrupt).
    let mut earliest = u64::MAX;
    for i in 0..MAX_TIMERS {
        if IDS[i].load(Ordering::Relaxed) == 0 { continue; }
        let dl = TIMERS[i].load(Ordering::Relaxed);
        if dl != 0 && dl < earliest { earliest = dl; }
    }
    if earliest == u64::MAX { None } else { Some(ticks_until(earliest)) }
}
