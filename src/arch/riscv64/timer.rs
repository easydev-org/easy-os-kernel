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
fn set_cmp(v: u64) { unsafe { core::ptr::write_volatile(MTIMECMP0 as *mut u64, v) } }

pub fn init(hz: u32) {
    set_cmp(mtime() + period(hz));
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

/// Re-arm for the next period (called from the trap handler on MTI).
pub fn rearm() { set_cmp(mtime() + period(100)); }

/// Full bring-up: enable MTIE + arm the comparator. IRQs are unmasked by sched::run.
pub fn bring_up() {
    init(100);
    crate::arch::riscv64::smp::init_ipi();
}
