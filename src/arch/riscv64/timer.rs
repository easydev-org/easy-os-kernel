//! riscv64 timer — CLINT machine timer (mtime/mtimecmp) in M-mode. Same API as
//! the aarch64/x86 timer modules. QEMU virt: CLINT @ 0x0200_0000, mtimecmp0 @ +0x4000,
//! mtime @ +0xBFF8. The machine timer interrupt is M-mode cause 7 (MTI).

pub const IRQ_TIMER: u8 = 0x20;
const CLINT: usize = 0x0200_0000;
const MTIMECMP0: usize = CLINT + 0x4000;
const MTIME: usize = CLINT + 0xBFF8;
// QEMU virt timebase is 10 MHz. hz ticks/sec => period = 10_000_000/hz.
const TIMEBASE: u64 = 10_000_000;

fn period(hz: u32) -> u64 { if hz > 0 { TIMEBASE / hz as u64 } else { TIMEBASE / 100 } }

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
pub fn eoi() {}
pub fn mask_all() { unsafe { core::arch::asm!("csrc mstatus, {}", in(reg) (1u64 << 3), options(nomem, nostack)); } }
pub fn unmask_timer() {}
pub fn enable_interrupts() { crate::arch::riscv64::cpu::enable_interrupts() }
pub fn disable_interrupts() { crate::arch::riscv64::cpu::disable_interrupts() }

/// No GIC on riscv; the PLIC handles external IRQs. GIC-style helpers are no-ops
/// except ack/eoi which map onto the PLIC claim/complete if used.
pub fn gic_init() {}
pub fn irq_ack() -> u32 { 0 }
pub fn irq_eoi(_iar: u32) {}

/// Re-arm for the next period (called from the trap handler on MTI/STI).
pub fn rearm() {
    let deadline = mtime() + period(100);
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::set_timer(deadline);
    } else {
        set_cmp(deadline);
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
