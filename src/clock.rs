//! Kernel time accounting (seL4 MCS `usToTicks`/`ticksToUs` model).
//!
//! The kernel tick is 100 Hz (the timer interrupt rate, seL4 `TIMER_FREQUENCY`
//! in easyos): `now()` counts ticks. MCS deadlines are programmed to the
//! hardware counter (rdtsc / CNTVCT / rdtime) by converting a tick delta to
//! counter units with the counter frequency (`ticks_to_counter`).
use core::sync::atomic::{AtomicU64, Ordering};

/// Counter frequency (Hz) = seL4 `TIMER_FREQUENCY`.
static HZ: AtomicU64 = AtomicU64::new(0);
/// Timer interrupts since boot (statistics only; `now` uses the counter).
static TICKS: AtomicU64 = AtomicU64::new(0);
/// Hardware counter value at boot (origin of `now()`).
static COUNTER0: AtomicU64 = AtomicU64::new(0);

/// Program the timer frequency. Called once at boot after the PMM is up.
pub fn init(hz: u32) {
    HZ.store(hz as u64, Ordering::Relaxed);
    TICKS.store(0, Ordering::Relaxed);
    COUNTER0.store(crate::arch::counter(), Ordering::Relaxed);
}

/// Bump the tick counter — called from the timer ISR.
pub fn tick() {
    TICKS.fetch_add(1, Ordering::Relaxed);
}

/// Timer interrupt frequency (Hz) programmed at boot (used by MCS
/// `SchedControl_ConfigureFlags` to convert seL4 microsecond arguments to ticks).
pub fn hz() -> u64 {
    HZ.load(Ordering::Relaxed)
}

/// seL4 `usToTicks`: convert microseconds to timer ticks (rounding down, but
/// never below one tick when the caller asked for non-zero time).
pub fn us_to_ticks(us: u64) -> u64 {
    let h = hz();
    if h == 0 { return us; }
    let t = (us as u128 * h as u128) / 1_000_000u128;
    if t == 0 { if us == 0 { 0 } else { 1 } } else { t as u64 }
}

/// seL4 `ticksToUs`: convert timer ticks back to microseconds.
pub fn ticks_to_us(ticks: u64) -> u64 {
    let h = hz();
    if h == 0 { return ticks; }
    ((ticks as u128 * 1_000_000u128) / h as u128) as u64
}

/// seL4 `getCurrentTime` (tick units, 100 Hz in easyos).
pub fn now() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// Hardware counter value now (used to compute relative deadlines).
pub fn counter_now() -> u64 { crate::arch::counter() }

/// Convert a tick *delta* to hardware-counter units (relative to a counter
/// value): used by `setDeadline` which takes the native counter.
pub fn ticks_to_counter_delta(ticks: u64) -> u64 {
    let h = HZ.load(Ordering::Relaxed).max(1);
    let freq = crate::arch::counter_hz().max(1);
    ((ticks as u128 * freq as u128) / h as u128) as u64
}
