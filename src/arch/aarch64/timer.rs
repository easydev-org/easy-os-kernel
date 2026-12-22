//! aarch64 timer (ARM Generic Timer, CNTP) — same API as x86 timer.rs.

pub const IRQ_TIMER: u8 = 0x20;
const CNTFRQ: u64 = 62_500_000;

pub fn init(hz: u32) {
    let period = if hz > 0 { CNTFRQ / hz as u64 } else { CNTFRQ / 100 };
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64, options(nomem, nostack));
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) period, options(nomem, nostack));
    }
}
pub fn eoi() {}
pub fn mask_all() { unsafe { core::arch::asm!("msr daifset, #0x2", options(nomem, nostack)) } }
pub fn unmask_timer() {}
pub fn enable_interrupts() { crate::arch::aarch64::cpu::enable_interrupts() }
pub fn disable_interrupts() { crate::arch::aarch64::cpu::disable_interrupts() }

// ---- GICv2 (group0) init: the recipe proven in the mini-kernel (src/arch/aarch64/
//      main.rs). Enables the distributor + CPU interface and the CNTP/CNTV PPIs so
//      the generic timer IRQ is actually delivered to EL1. QEMU virt: GICD 0x0800_0000,
//      GICC 0x0801_0000; CNTP PPI=30, CNTV PPI=27.
const GICD: usize = 0x0800_0000;
const GICC: usize = 0x0801_0000;
const PPI_CNTP: u32 = 30;
const PPI_CNTV: u32 = 27;

pub fn gic_init() {
    unsafe {
        let w = |off: usize, v: u32| core::ptr::write_volatile((GICD + off) as *mut u32, v);
        let w8 = |off: usize, v: u8| core::ptr::write_volatile((GICD + off) as *mut u8, v);
        w(0x000, 0); // disable distributor while configuring
        w(0x080, 0);
        w8(0x400 + PPI_CNTP as usize, 0); // group0
        w8(0x400 + PPI_CNTV as usize, 0);
        w(0x0C04, 0); // CPU interface: SGI/PPI priority mask region? clear
        // Enable SGI 1 (TLB shootdown IPI) + the CNTP/CNTV PPIs.
        w(0x100, (1 << crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI) | (1 << PPI_CNTP) | (1 << PPI_CNTV));
        w8(0x404 + 1, 0); // SGI 1 priority
        w(0x000, 1); // enable distributor
        core::arch::asm!("dsb sy", "isb");
        // CPU interface: priority mask, acknowledge, enable.
        core::ptr::write_volatile((GICC + 0x004) as *mut u32, 0xff);
        core::ptr::write_volatile((GICC + 0x008) as *mut u32, 0);
        core::ptr::write_volatile((GICC + 0x000) as *mut u32, 1);
        core::arch::asm!("dsb sy", "isb");
        crate::arch::aarch64::smp::SGI_READY.store(true, core::sync::atomic::Ordering::SeqCst);
    }
}

/// Route an SPI (GIC INTID >= 32) to the boot CPU: enable it in the
/// distributor, give it high priority and target CPU 0. SGIs/PPIs (< 32) are
/// already enabled by gic_init(). Returns true if the line is usable.
pub fn gic_route(intid: u32) -> bool {
    if intid >= 1020 { return false; }
    if intid < 32 { return true; } // SGI/PPI: already configured
    unsafe {
        let w = |off: usize, v: u32| core::ptr::write_volatile((GICD + off) as *mut u32, v);
        let w8 = |off: usize, v: u8| core::ptr::write_volatile((GICD + off) as *mut u8, v);
        // Priority: 0x00 (highest) for this INTID.
        w8(0x400 + intid as usize, 0x00);
        // Target CPU 0 (GICD_ITARGETSR is byte-addressable per INTID).
        w8(0x800 + intid as usize, 0x01);
        // Enable in GICD_ISENABLER<n>: 32 INTIDs per register, starting at 0x100.
        let reg = 0x100 + 4 * (intid / 32) as usize;
        let cur = core::ptr::read_volatile((GICD + reg) as *const u32);
        w(reg, cur | (1u32 << (intid % 32)));
        core::arch::asm!("dsb sy", "isb");
    }
    true
}

pub fn irq_ack() -> u32 {
    unsafe { core::ptr::read_volatile((GICC + 0x00C) as *const u32) }
}
pub fn irq_eoi(iar: u32) {
    unsafe { core::ptr::write_volatile((GICC + 0x010) as *mut u32, iar); core::arch::asm!("dsb sy"); }
}
pub fn rearm() {
    let period = CNTFRQ / 100;
    unsafe {
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) period, options(nomem, nostack));
    }
}

/// Full bring-up: GIC init + arm CNTP + unmask IRQs (DAIF.I). Call once at boot.
/// Per-CPU GICv2 interface setup for an AP: enable the banked CPU interface and
/// its priority mask. The distributor-side enables (SGI 1, CNTP/CNTV PPIs) are
/// global and already done by the BSP in `gic_init()`.
pub fn gic_init_cpu() {
    unsafe {
        core::ptr::write_volatile((GICC + 0x004) as *mut u32, 0xff);
        core::ptr::write_volatile((GICC + 0x008) as *mut u32, 0);
        core::ptr::write_volatile((GICC + 0x000) as *mut u32, 1);
        core::arch::asm!("dsb sy", "isb");
    }
}

/// Per-CPU timer setup for an AP: enable the CNTP timer and arm the first
/// period. NN
pub fn init_cpu() {
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64, options(nomem, nostack));
    }
    rearm();
}

pub fn bring_up() {
    gic_init();
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64, options(nomem, nostack));
    }
    rearm();
    // NOTE: do not unmask IRQs here; sched::run() enables them at each loop iteration
    // after the scheduler state is set up.
}
