//! riscv64 timer — CLINT machine timer (mtime/mtimecmp) in M-mode. Same API as
//! the aarch64/x86 timer modules. QEMU virt: CLINT @ 0x0200_0000, mtimecmp0 @ +0x4000,
//! mtime @ +0xBFF8. The machine timer interrupt is M-mode cause 7 (MTI).

const CLINT: usize = 0x0200_0000;
const MTIMECMP0: usize = CLINT + 0x4000;
const MTIME: usize = CLINT + 0xBFF8;
// Timebase from the boot DTB `timebase-frequency` (seL4 platform
// TIMER_FREQUENCY); QEMU virt default is 10 MHz. hz ticks/sec => period = freq/hz.
fn timebase() -> u64 { crate::arch::riscv64::boot::timebase_hz() }

fn period(hz: u32) -> u64 { let t = timebase(); if hz > 0 { t / hz as u64 } else { t / 100 } }

fn mtime() -> u64 { unsafe { core::ptr::read_volatile(MTIME as *const u64) } }
/// Each hart has its own mtimecmp at CLINT+0x4000+8*hart (hart 0 = MTIMECMP0).
fn set_cmp_for(core: usize, v: u64) {
    unsafe { core::ptr::write_volatile((MTIMECMP0 + 8 * (core & 7)) as *mut u64, v) }
}
fn set_cmp(v: u64) { set_cmp_for(crate::arch::riscv64::smp::this_cpu(), v) }

pub fn init(hz: u32) {
    let deadline = mtime() + period(hz);
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::set_timer(deadline);
        // Under SBI the supervisor timer interrupt is mie.STIE (bit 5).
        unsafe { core::arch::asm!("csrs mie, {}", in(reg) (1u64 << 5), options(nomem, nostack)); }
        return;
    }
    set_cmp(deadline);
    // Enable machine timer interrupt (mie.MTIE = bit 7).
    unsafe { core::arch::asm!("csrs mie, {}", in(reg) (1u64 << 7), options(nomem, nostack)); }
}
/// Re-arm for the next period (called from the trap handler on MTI/STI).
pub fn rearm() {
    let deadline = mtime() + period(100);
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::set_timer(deadline);
    } else {
        set_cmp(deadline);
    }
}

/// seL4 `ackDeadlineIRQ` (MCS): park the comparator in the far future so the
/// level-triggered timer interrupt deasserts until `set_deadline_ticks`.
pub fn ack_deadline() {
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::set_timer(u64::MAX);
    } else {
        set_cmp(u64::MAX);
    }
}

/// seL4 `setDeadline(deadline)`: absolute mtime deadline (one-shot). SBI
/// set_timer or the per-hart CLINT mtimecmp (same as rearm, absolute value).
pub fn set_deadline_ticks(counter_deadline: u64) {
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::set_timer(counter_deadline);
    } else {
        set_cmp(counter_deadline);
    }
}

/// Full bring-up: enable MTIE + arm the comparator. IRQs are unmasked by sched::run.
/// Per-hart timer setup for an AP: arm this hart's comparator + enable MTIE.
pub fn init_cpu() {
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::set_timer(mtime() + period(100));
        unsafe { core::arch::asm!("csrs mie, {}", in(reg) (1u64 << 5), options(nomem, nostack)); }
        return;
    }
    set_cmp(mtime() + period(100));
    unsafe { core::arch::asm!("csrs mie, {}", in(reg) (1u64 << 7), options(nomem, nostack)); }
}

pub fn bring_up() {
    crate::arch::riscv64::sbi::probe();
    init(100);
    crate::arch::riscv64::smp::init_ipi();
}
