//! Shared read-only clock page (vDSO-style).
//!
//! The kernel owns the timer, so it keeps one physical frame — the "clock page"
//! — updated on every tick. Every task that holds a capability to this page gets
//! it mapped READ-ONLY at a fixed user virtual address. Reading the current time
//! is then just a memory load: no syscall, no IPC. This is the design rule
//! "high-frequency clock/random must not cross IPC".

use crate::arch;
use crate::pmm;
use core::sync::atomic::{AtomicU64, Ordering};

/// Fixed user virtual address where the clock page is mapped read-only.
/// Arch-specific: riscv64 Sv39 has a 39-bit VA (user window below 0x40_0000_0000),
/// so 0x80_2000_0000 is non-canonical there (a user load faulted at 0x8020000020 in
/// netstack's clock_millis). Place it in the gap between the user stack top
/// (0x20_2000_0000) and SHARED_VA_BASE (0x24_0000_0000).
#[cfg(target_arch = "riscv64")]
pub const CLOCK_VA: u64 = 0x23_0000_0000;
#[cfg(not(target_arch = "riscv64"))]
pub const CLOCK_VA: u64 = 0x80_2000_0000;

/// Layout of the clock page (must match what user programs read).
#[repr(C)]
pub struct ClockPage {
    pub magic: u64,
    pub ticks: u64,   // timer interrupts since boot
    pub hz: u64,      // timer frequency
    pub seconds: u64, // ticks / hz
    pub millis: u64,  // (ticks % hz) * 1000 / hz
    /// Monotonic arch counter value (x86 TSC / aarch64 CNTVCT / riscv time),
    /// refreshed on every tick. A user reads it live via the arch counter
    /// wherever available; this field is the last tick snapshot for the
    /// arch-neutral userspace view.
    pub counter: u64,
    /// Frequency (Hz) of `counter`'s underlying clock (0 = unavailable; use
    /// ticks/hz instead).
    pub counter_hz: u64,
    /// Nanoseconds since boot at the last tick (ticks * 1e9 / hz).
    pub ns: u64,
}

/// Read the arch monotonic counter (NaN-safe: 0 if unavailable).
#[inline]
pub fn counter() -> u64 {
    #[cfg(target_arch = "x86_64")]
    { arch::counter() }
    #[cfg(target_arch = "aarch64")]
    { arch::counter() }
    #[cfg(target_arch = "riscv64")]
    { arch::counter() }
}

#[inline]
pub fn counter_hz() -> u64 {
    #[cfg(target_arch = "x86_64")]
    { arch::counter_hz() }
    #[cfg(target_arch = "aarch64")]
    { arch::counter_hz() }
    #[cfg(target_arch = "riscv64")]
    { arch::counter_hz() }
}

pub const CLOCK_MAGIC: u64 = 0x434c_4f43_4b00_0001; // "CLOCK"

/// Set once in `init` before any task runs; read-only afterwards.
static CLOCK_PHYS: AtomicU64 = AtomicU64::new(0);
/// Set once in `init`; `tick`/`now` access the page through this pointer.
/// Writes are atomic 64-bit stores (the page is shared read-only with ring 3).
static CLOCK_PTR: AtomicU64 = AtomicU64::new(0);

/// Allocate the clock page. Called once at boot after the PMM is up.
pub fn init(hz: u32) {
    let phys = pmm::alloc_frame().expect("clock page frame");
    unsafe {
        CLOCK_PHYS.store(phys, Ordering::Relaxed);
        let p = phys as *mut ClockPage;
        CLOCK_PTR.store(p as u64, Ordering::Release);
        (*p).magic = CLOCK_MAGIC;
        (*p).ticks = 0;
        (*p).hz = hz as u64;
        (*p).seconds = 0;
        (*p).millis = 0;
        (*p).counter = counter();
        (*p).counter_hz = counter_hz();
        (*p).ns = 0;
    }
}

/// Bump the tick counter — called from the timer ISR.
pub fn tick() {
    let ptr = CLOCK_PTR.load(Ordering::Acquire) as *mut ClockPage;
    if ptr.is_null() { return; }
    unsafe {
        let p = ptr;
        let t = core::ptr::read_volatile(&raw const (*p).ticks).wrapping_add(1);
        core::ptr::write_volatile(&raw mut (*p).ticks, t);
        let hz = core::ptr::read_volatile(&raw const (*p).hz);
        if hz != 0 {
            core::ptr::write_volatile(&raw mut (*p).seconds, t / hz);
            core::ptr::write_volatile(&raw mut (*p).millis, (t % hz) * 1000 / hz);
            core::ptr::write_volatile(&raw mut (*p).ns, t * 1_000_000_000 / hz);
        }
        core::ptr::write_volatile(&raw mut (*p).counter, counter());
        if core::ptr::read_volatile(&raw const (*p).counter_hz) == 0 {
            core::ptr::write_volatile(&raw mut (*p).counter_hz, counter_hz());
        }
    }
}

pub fn phys() -> u64 {
    CLOCK_PHYS.load(Ordering::Relaxed)
}

/// Timer interrupt frequency (Hz) programmed at boot (used by MCS
/// `SchedControl_ConfigureFlags` to convert seL4 microsecond arguments to ticks).
pub fn hz() -> u64 {
    let ptr = CLOCK_PTR.load(Ordering::Acquire) as *const ClockPage;
    if ptr.is_null() { 0 } else { unsafe { core::ptr::read_volatile(&raw const (*ptr).hz) } }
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

/// Current timer tick count (for sleep/timeouts).
pub fn now() -> u64 {
    let ptr = CLOCK_PTR.load(Ordering::Acquire) as *const ClockPage;
    if ptr.is_null() { 0 } else { unsafe { core::ptr::read_volatile(&raw const (*ptr).ticks) } }
}
/// Map the clock page read-only (user-accessible) into an address space.
pub fn map_into(pml4: u64) {
    arch::map_page(
        pml4,
        CLOCK_VA,
        phys(),
        arch::map::READ | arch::map::USER, // NOT writable: read-only
    );
}
