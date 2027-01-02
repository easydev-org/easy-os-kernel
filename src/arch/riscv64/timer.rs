//! riscv64 timer — S-mode timer interrupts (`sie.STIE`, scause 0x8000..5) armed
//! through the SBI set_timer call (the M-mode shim programs the CLINT and
//! injects `mip.STIP`). Same API as the aarch64/x86 timer modules.

// Timebase from the boot DTB `timebase-frequency` (seL4 platform
// TIMER_FREQUENCY); QEMU virt default is 10 MHz. hz ticks/sec => period = freq/hz.
fn timebase() -> u64 { crate::arch::riscv64::boot::timebase_hz() }

fn period(hz: u32) -> u64 { let t = timebase(); if hz > 0 { t / hz as u64 } else { t / 100 } }

/// Read the architectural `time` counter (`rdtime`; `scounteren`/`mcounteren`
/// enable TM for U/S mode).
fn mtime() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("rdtime {}", out(reg) v, options(nomem, nostack)); }
    v
}

fn enable_stie() {
    unsafe { core::arch::asm!("csrs sie, {}", in(reg) (1u64 << 5), options(nomem, nostack)); }
}

pub fn init(hz: u32) {
    crate::arch::riscv64::sbi::set_timer(mtime() + period(hz));
    enable_stie();
}

/// Re-arm for the next period (called from the trap handler on STI).
#[allow(dead_code)]
pub fn rearm() {
    crate::arch::riscv64::sbi::set_timer(mtime() + period(100));
}

/// seL4 `ackDeadlineIRQ` (MCS): park the comparator in the far future so the
/// level-triggered timer interrupt deasserts until `set_deadline_ticks`.
pub fn ack_deadline() {
    crate::arch::riscv64::sbi::set_timer(u64::MAX);
}

/// seL4 `setDeadline(deadline)`: absolute time deadline (one-shot).
pub fn set_deadline_ticks(counter_deadline: u64) {
    crate::arch::riscv64::sbi::set_timer(counter_deadline);
}

/// Per-hart timer setup for an AP: arm this hart's timer + enable STIE.
pub fn init_cpu() {
    crate::arch::riscv64::sbi::set_timer(mtime() + period(100));
    enable_stie();
}

pub fn bring_up() {
    crate::arch::riscv64::sbi::probe();
    init(100);
    crate::arch::riscv64::smp::init_ipi();
}
