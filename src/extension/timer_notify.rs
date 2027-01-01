//! P1-2: timer notification (easyos extension).
//!
//! seL4 has no user-accessible timer: the kernel timer IRQ is reserved and a
//! thread can only sleep by polling/yielding. The extension adds a one-shot
//! timer on a Notification object:
//!
//!   * syscall `SYS_EXT_NTFN_TIMEOUT` (cap = Notification cap with send right,
//!     MR0 = timeout in microseconds; 0 cancels). Arms the notification to be
//!     signalled after `timeout_us` with the **cap's badge** (exactly the
//!     badge a direct `Send` on that cap would deliver, so a timer signal can
//!     never impersonate another sender). A thread blocked in `Wait`/`Recv`
//!     on the notification wakes when the deadline passes.
//!   * One timer per Notification object (keyed by its object id, badge is
//!     the arming cap's badge): a later arm replaces the previous deadline,
//!     the arm is removed when the timer fires or the Notification is
//!     destroyed, and the table grows with armed notifications (no fixed
//!     slot pool to exhaust). The seL4 notification_t is 64 B and stays as
//!     is (untouched layout).
//!   * Deadlines are hardware-counter values (like MCS `setDeadline`), so the
//!     timer ISR fires at the exact deadline when it is the earliest event:
//!     `next_interrupt_locked` folds the earliest armed notification deadline
//!     into the one-shot timer programming, and the timer ISR calls
//!     `fire_due()` to signal every notification whose deadline has passed.
//!   * The arm list is capped at `MAX_TIMERS` entries to bound kernel memory
//!     and ISR work; exceeding it returns SE_NOT_ENOUGH_MEMORY.
//!
//! This is an extension: the syscall number (`-1000`) and the timer state are
//! not part of seL4; strict seL4 builds reject the syscall as unknown. The
//! authority is exactly a Notification cap's send right — arm uses the same
//! cap rights check as Send and delivers the same badge.

/// Extension syscall number (outside seL4's -1..-33 space); shared constant.
pub const SYS_EXT_NTFN_TIMEOUT: i64 = crate::abi::SYS_EXT_NTFN_TIMEOUT;
/// Maximum simultaneously armed notification timers (bounded kernel memory).
pub const MAX_TIMERS: usize = crate::abi::MAX_EXT_TIMERS as usize;

/// Convert a microsecond timeout to an absolute kernel-counter deadline.
fn counter_deadline_us(timeout_us: u64) -> u64 {
    let freq = crate::arch::counter_hz().max(1);
    let delta = ((timeout_us as u128 * freq as u128) / 1_000_000u128) as u64;
    crate::arch::counter().wrapping_add(delta.max(1))
}

/// Convert an absolute counter deadline to ticks-from-now (ceil, >= 1).
fn ticks_until(counter_deadline: u64) -> u64 {
    let now = crate::arch::counter();
    let hz = crate::clock::hz().max(1);
    let freq = crate::arch::counter_hz().max(1);
    if counter_deadline <= now { return 0; }
    let delta = (counter_deadline - now) as u128;
    let ticks = ((delta * hz as u128) + (freq as u128) - 1) / (freq as u128);
    (ticks as u64).max(1)
}

/// Arm (or re-arm) notification `ntfn_id` for `timeout_us` microseconds with
/// `badge`. Returns 0 on success, SE_INVALID_CAPABILITY when the object is not
/// a live Notification.
pub fn arm(ntfn_id: u64, timeout_us: u64, badge: u64) -> u64 {
    if !super::ENABLED { return crate::abi::SE_ILLEGAL_OPERATION; }
    if !crate::object::notification_exists(ntfn_id) {
        return crate::abi::SE_INVALID_CAPABILITY;
    }
    let deadline = if timeout_us == 0 { 0 } else { counter_deadline_us(timeout_us) };
    if crate::object::notification_arm_timer(ntfn_id, deadline, badge) {
        0
    } else {
        crate::abi::SE_NOT_ENOUGH_MEMORY
    }
}

/// Cancel any timer armed on `ntfn_id` (called when the Notification is
/// destroyed so a stale id can never fire).
pub fn cancel(ntfn_id: u64) {
    if ntfn_id == 0 { return; }
    let _ = crate::object::notification_cancel_timer(ntfn_id);
}

/// Fire every armed notification whose deadline has passed. Returns true when
/// at least one notification was signalled. Called from the timer ISR.
pub fn fire_due(_now: u64) -> bool {
    if !super::ENABLED { return false; }
    let now = crate::arch::counter();
    let due = crate::object::notification_take_due_timers(now);
    let mut fired = false;
    for &(id, badge) in due.iter() {
        if crate::object::notify_signal(id, badge) { fired = true; }
    }
    fired
}

/// Earliest armed deadline in ticks-from-now (for next_interrupt_locked), or
/// None when no notification timer is armed.
pub fn next_deadline() -> Option<u64> {
    if !super::ENABLED { return None; }
    let dl = crate::object::notification_earliest_deadline();
    if dl == 0 { None } else { Some(ticks_until(dl)) }
}
