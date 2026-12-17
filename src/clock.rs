//! Shared read-only clock page (vDSO-style).
//!
//! The kernel owns the timer, so it keeps one physical frame — the "clock page"
//! — updated on every tick. Every task that holds a capability to this page gets
//! it mapped READ-ONLY at a fixed user virtual address. Reading the current time
//! is then just a memory load: no syscall, no IPC. This is the design rule
//! "high-frequency clock/random must not cross IPC".

use crate::arch;
use crate::pmm;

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
}

pub const CLOCK_MAGIC: u64 = 0x434c_4f43_4b00_0001; // "CLOCK"

static mut CLOCK_PHYS: u64 = 0;
static mut CLOCK_PTR: *mut ClockPage = core::ptr::null_mut();
static mut HZ: u64 = 0;

/// Allocate the clock page. Called once at boot after the PMM is up.
pub fn init(hz: u32) {
    let phys = pmm::alloc_frame().expect("clock page frame");
    unsafe {
        CLOCK_PHYS = phys;
        HZ = hz as u64;
        let p = phys as *mut ClockPage;
        CLOCK_PTR = p;
        (*p).magic = CLOCK_MAGIC;
        (*p).ticks = 0;
        (*p).hz = hz as u64;
        (*p).seconds = 0;
        (*p).millis = 0;
    }
}

/// Bump the tick counter — called from the timer ISR.
pub fn tick() {
    unsafe {
        let p = CLOCK_PTR;
        if p.is_null() {
            return;
        }
        let t = (*p).ticks + 1;
        (*p).ticks = t;
        let hz = (*p).hz;
        if hz != 0 {
            (*p).seconds = t / hz;
            (*p).millis = (t % hz) * 1000 / hz;
        }
    }
}

pub fn phys() -> u64 {
    unsafe { CLOCK_PHYS }
}

/// Current timer tick count (for sleep/timeouts).
pub fn now() -> u64 {
    unsafe {
        let p = CLOCK_PTR;
        if p.is_null() { 0 } else { (*p).ticks }
    }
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
