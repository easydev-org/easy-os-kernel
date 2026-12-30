//! Kernel timer tick accounting (internal only).
//!
//! The kernel provides only the mechanism: the timer interrupt increments an
//! internal tick counter that the scheduler and MCS budget accounting read.
//! There is no shared user-visible clock page — time semantics live entirely
//! in user space, which reads the hardware counter directly (x86_64 `rdtsc`,
//! aarch64 `CNTVCT_EL0`, riscv64 `rdtime`) and converts with the counter
//! frequency (x86_64: BootInfo extra chunk `X86_TSC_FREQ`; aarch64:
//! `CNTFRQ_EL0`; riscv64: the 10 MHz QEMU virt timebase).

use core::sync::atomic::{AtomicU64, Ordering};

/// Timer interrupt frequency (Hz) programmed at boot.
static HZ: AtomicU64 = AtomicU64::new(0);
/// Timer interrupts since boot.
static TICKS: AtomicU64 = AtomicU64::new(0);

/// Program the timer frequency. Called once at boot after the PMM is up.
pub fn init(hz: u32) {
    HZ.store(hz as u64, Ordering::Relaxed);
    TICKS.store(0, Ordering::Relaxed);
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

/// Current timer tick count (for sleep/timeouts/scheduling).
pub fn now() -> u64 {
    TICKS.load(Ordering::Relaxed)
}
