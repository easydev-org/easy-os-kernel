//! aarch64 timer (ARM Generic Timer, CNTP) — same API as x86 timer.rs.

/// Read the real counter frequency (QEMU -cpu max reports 1 GHz; cortex-a57
/// reports 62.5 MHz). Hardcoding it made the timer fire 16x too fast on `max`.
#[inline]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)); }
    if v == 0 { 62_500_000 } else { v }
}

pub fn init(hz: u32) {
    let period = if hz > 0 { cntfrq() / hz as u64 } else { cntfrq() / 100 };
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64, options(nomem, nostack));
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) period, options(nomem, nostack));
    }
}
// ---- GICv2 (group0) init: the recipe proven in the mini-kernel (src/arch/aarch64/
//      main.rs). Enables the distributor + CPU interface and the CNTP/CNTV PPIs so
//      the generic timer IRQ is actually delivered to EL1. QEMU virt: GICD 0x0800_0000,
//      GICC 0x0801_0000; CNTP PPI=30, CNTV PPI=27.
const GICD_PA: usize = 0x0800_0000;
const GICC_PA: usize = 0x0801_0000;
const GICR_PA: usize = 0x080a_0000;
#[inline(always)] fn gicd() -> usize { crate::arch::aarch64::paging::pa_to_va(GICD_PA as u64) as usize }
#[inline(always)] fn gicc() -> usize { crate::arch::aarch64::paging::pa_to_va(GICC_PA as u64) as usize }
#[inline(always)] fn gicr() -> usize { crate::arch::aarch64::paging::pa_to_va(GICR_PA as u64) as usize }
const GICR_STRIDE: usize = 0x20000;
const PPI_CNTP: u32 = 30;
const PPI_CNTV: u32 = 27;
/// EL2 physical timer (used when the kernel runs at EL2 with VHE: EL2 accesses
/// to CNTP_*_EL0 are redirected to CNTHP_*_EL2, which signals PPI 26).
const PPI_CNTHP: u32 = 26;

/// GIC version probe: GICD_PIDR2[7:4] is the architecture revision (2 = GICv2,
/// 3 = GICv3). Read at runtime so the same kernel image boots either machine.
pub fn gic_v3() -> bool {
    // GICv2's distributor is a 4 KiB frame (GICD_PIDR2 at 0xFE8, arch rev 2).
    // GICv3's is 64 KiB (GICD_PIDR2 at 0xFFE8, arch rev 3). Probe the v2
    // offset first so a GICv2 machine never touches the unmapped 0xFFE8 hole.
    let v2 = unsafe { core::ptr::read_volatile((gicd() + 0xfe8) as *const u32) };
    if ((v2 >> 4) & 0xf) == 2 { return false; }
    let v3 = unsafe { core::ptr::read_volatile((gicd() + 0xffe8) as *const u32) };
    ((v3 >> 4) & 0xf) == 3
}

#[inline]
unsafe fn gicd_wait_rwp() {
    let mut n = 0u32;
    while core::ptr::read_volatile((gicd() + 0x0000) as *const u32) & (1 << 31) != 0 {
        n += 1;
        if n > 1_000_000 { break; }
    }
}

/// GICv3 secure (Group 0) distributor + redistributor + CPU interface bring-up.
/// Runs at EL1 Secure (the kernel is entered from EL3 with NS=0), so group 0
/// and the ICC_*_EL1 system registers are used.
unsafe fn gicv3_init() {
    let w = |off: usize, v: u32| core::ptr::write_volatile((gicd() + off) as *mut u32, v);
    let w8 = |off: usize, v: u8| core::ptr::write_volatile((gicd() + off) as *mut u8, v);
    // Distributor: disable, then enable Affinity Routing (secure) + Group 0.
    w(0x0000, 0);
    gicd_wait_rwp();
    w(0x0000, (1 << 4) | 1); // ARE_S | EnableGrp0
    gicd_wait_rwp();
    // Redistributor for CPU 0: wake it (clear ProcessorSleep, wait ChildrenAsleep).
    let r = gicr();
    core::ptr::write_volatile((r + 0x14) as *mut u32, 0); // GICR_WAKER
    let mut n = 0u32;
    while core::ptr::read_volatile((r + 0x14) as *const u32) & (1 << 2) != 0 {
        n += 1;
        if n > 1_000_000 { break; }
    }
    let sgi = r + 0x10000; // GICR_SGI_BASE
    core::ptr::write_volatile((sgi + 0x080) as *mut u32, 0); // IGROUPR0 = group0
    let p = (sgi + 0x400) as *mut u8;
    core::ptr::write_volatile(p.add(crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI as usize), 0);
    core::ptr::write_volatile(p.add(PPI_CNTP as usize), 0);
    core::ptr::write_volatile(p.add(PPI_CNTV as usize), 0);
    core::ptr::write_volatile(p.add(PPI_CNTHP as usize), 0);
    core::ptr::write_volatile((sgi + 0x100) as *mut u32,
        (1 << crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI) | (1 << PPI_CNTP) | (1 << PPI_CNTV) | (1 << PPI_CNTHP));
    // CPU interface: enable system-register access, priority mask, group 0.
    core::arch::asm!("msr icc_sre_el1, {}", in(reg) 7u64, options(nomem, nostack));
    core::arch::asm!("isb", options(nomem, nostack));
    core::arch::asm!("msr icc_pmr_el1, {}", in(reg) 0xffu64, options(nomem, nostack));
    core::arch::asm!("msr icc_bpr0_el1, {}", in(reg) 0u64, options(nomem, nostack));
    core::arch::asm!("msr icc_igrpen0_el1, {}", in(reg) 1u64, options(nomem, nostack));
    core::arch::asm!("isb", options(nomem, nostack));
    let _ = (w8, w);
}

pub fn gic_init() {
    if gic_v3() {
        unsafe { gicv3_init(); }
        crate::arch::aarch64::smp::SGI_READY.store(true, core::sync::atomic::Ordering::SeqCst);
        return;
    }
    unsafe {
        let w = |off: usize, v: u32| core::ptr::write_volatile((gicd() + off) as *mut u32, v);
        let w8 = |off: usize, v: u8| core::ptr::write_volatile((gicd() + off) as *mut u8, v);
        w(0x000, 0); // disable distributor while configuring
        w(0x080, 0);
        w8(0x400 + PPI_CNTP as usize, 0); // group0
        w8(0x400 + PPI_CNTV as usize, 0);
        w8(0x400 + PPI_CNTHP as usize, 0);
        w(0x0C04, 0); // CPU interface: SGI/PPI priority mask region? clear
        // Enable SGI 1 (TLB shootdown IPI) + the CNTP/CNTV/CNTHP PPIs.
        w(0x100, (1 << crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI) | (1 << PPI_CNTP) | (1 << PPI_CNTV) | (1 << PPI_CNTHP));
        w8(0x404 + 1, 0); // SGI 1 priority
        w(0x000, 1); // enable distributor
        core::arch::asm!("dsb sy", "isb");
        // CPU interface: priority mask, acknowledge, enable.
        core::ptr::write_volatile((gicc() + 0x004) as *mut u32, 0xff);
        core::ptr::write_volatile((gicc() + 0x008) as *mut u32, 0);
        core::ptr::write_volatile((gicc() + 0x000) as *mut u32, 1);
        core::arch::asm!("dsb sy", "isb");
        crate::arch::aarch64::smp::SGI_READY.store(true, core::sync::atomic::Ordering::SeqCst);
    }
}

/// seL4 `maskInterrupt(mask, irq)`: mask/unmask an SPI via GICD_ICENABLER /
/// GICD_ISENABLER, or an SGI/PPI via GICR_SGI_BASE (GICv3) / GICD_ICENABLER0
/// (GICv2), matching seL4 gic_v3.h `gic_enable_clr/set` and gic_v2.h
/// `dist_enable_clr/set`.
pub fn gic_mask(irq: u32, mask: bool) -> bool {
    if irq > 1019 { return false; }
    unsafe {
        let word = (irq as usize / 32) * 4;
        let bit = 1u32 << (irq % 32);
        if irq < 32 && gic_v3() {
            // GICv3: SGIs/PPIs live in this CPU's redistributor.
            let sgi = gicr() + 0x10000;
            let off = if mask { 0x180 } else { 0x100 };
            core::ptr::write_volatile((sgi + off) as *mut u32, bit);
            core::arch::asm!("dsb sy", "isb");
        } else {
            let w = |off: usize, v: u32| core::ptr::write_volatile((gicd() + off) as *mut u32, v);
            if mask { w(0x180 + word, bit); } else { w(0x100 + word, bit); }
            gicd_wait_rwp();
        }
    }
    true
}

/// seL4 setIRQTrigger (GIC): configure an SPI's trigger mode in GICD_ICFGR.
/// `edge` true = edge-triggered (0b10), false = level-sensitive (0b00).
pub fn gic_set_trigger(intid: u32, edge: bool) -> bool {
    if intid < 32 || intid >= 1020 { return false; }
    let reg = 0xc00 + 4 * (intid / 16) as usize;
    let bit = 2 * (intid % 16) as u32;
    unsafe {
        let cur = core::ptr::read_volatile((gicd() + reg) as *const u32);
        let next = if edge { cur | (2u32 << bit) } else { cur & !(3u32 << bit) };
        core::ptr::write_volatile((gicd() + reg) as *mut u32, next);
    }
    true
}

/// Route an SPI (GIC INTID >= 32) to the boot CPU: enable it in the
/// distributor, give it high priority and target CPU 0. SGIs/PPIs (< 32) are
/// already enabled by gic_init(). Returns true if the line is usable.
pub fn gic_route(intid: u32) -> bool {
    if intid >= 1020 { return false; }
    if intid < 32 { return true; } // SGI/PPI: already configured
    if gic_v3() {
        unsafe {
            let w8 = |off: usize, v: u8| core::ptr::write_volatile((gicd() + off) as *mut u8, v);
            w8(0x400 + intid as usize, 0x00); // priority
            // Group 0 (secure) for this SPI.
            let greg = 0x080 + 4 * (intid / 32) as usize;
            let gcur = core::ptr::read_volatile((gicd() + greg) as *const u32);
            core::ptr::write_volatile((gicd() + greg) as *mut u32, gcur & !(1u32 << (intid % 32)));
            // Route to CPU 0: GICD_IROUTER = MPIDR affinity (0 = CPU0).
            core::ptr::write_volatile((gicd() + 0x6000 + 8 * intid as usize) as *mut u64, 0u64);
            let reg = 0x100 + 4 * (intid / 32) as usize;
            let cur = core::ptr::read_volatile((gicd() + reg) as *const u32);
            core::ptr::write_volatile((gicd() + reg) as *mut u32, cur | (1u32 << (intid % 32)));
            gicd_wait_rwp();
            core::arch::asm!("dsb sy", "isb");
        }
        return true;
    }
    unsafe {
        let w = |off: usize, v: u32| core::ptr::write_volatile((gicd() + off) as *mut u32, v);
        let w8 = |off: usize, v: u8| core::ptr::write_volatile((gicd() + off) as *mut u8, v);
        // Priority: 0x00 (highest) for this INTID.
        w8(0x400 + intid as usize, 0x00);
        // Target CPU 0 (GICD_ITARGETSR is byte-addressable per INTID).
        w8(0x800 + intid as usize, 0x01);
        // Enable in GICD_ISENABLER<n>: 32 INTIDs per register, starting at 0x100.
        let reg = 0x100 + 4 * (intid / 32) as usize;
        let cur = core::ptr::read_volatile((gicd() + reg) as *const u32);
        w(reg, cur | (1u32 << (intid % 32)));
        core::arch::asm!("dsb sy", "isb");
    }
    true
}

/// Route an SPR/PPI/SGI to `core`: for GICv3 MPIDR affinity routing sets
/// GICD_IROUTER (SPIs) or gicr() target for PPIs/SGIs; for GICv2 sets the
/// GICD_ITARGETSR byte to the target CPU mask. seL4 IRQIssueIRQHandlerTriggerCore.
pub fn gic_route_core(intid: u32, core: u32) -> bool {
    if intid >= 1020 { return false; }
    if gic_v3() {
        unsafe {
            let mpidr: u64;
            core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
            // Affinity of core: assume cores map linearly to Aff0 (qemu virt).
            let aff = (mpidr & !0xffu64) | (core as u64 & 0xff);
            let reg = 0x100 + 4 * (intid / 32) as usize;
            let cur = core::ptr::read_volatile((gicd() + reg) as *const u32);
            core::ptr::write_volatile((gicd() + reg) as *mut u32, cur | (1u32 << (intid % 32)));
            if intid >= 32 {
                core::ptr::write_volatile((gicd() + 0x6000 + 8 * intid as usize) as *mut u64, aff);
            }
            gicd_wait_rwp();
            core::arch::asm!("dsb sy", "isb");
            return true;
        }
    }
    if intid < 32 { return true; }
    unsafe {
        let w8 = |off: usize, v: u8| core::ptr::write_volatile((gicd() + off) as *mut u8, v);
        w8(0x800 + intid as usize, 1u8 << (core & 7));
        core::arch::asm!("dsb sy", "isb");
    }
    true
}

pub fn irq_ack() -> u32 {
    if gic_v3() {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, icc_iar0_el1", out(reg) v, options(nomem, nostack)); }
        return (v & 0xffffff) as u32;
    }
    unsafe { core::ptr::read_volatile((gicc() + 0x00C) as *const u32) }
}
pub fn irq_eoi(iar: u32) {
    if gic_v3() {
        unsafe {
            core::arch::asm!("msr icc_eoir0_el1, {}", in(reg) iar as u64, options(nomem, nostack));
            core::arch::asm!("dsb sy", options(nomem, nostack));
        }
        return;
    }
    unsafe { core::ptr::write_volatile((gicc() + 0x010) as *mut u32, iar); core::arch::asm!("dsb sy"); }
}
pub fn rearm() {
    let period = cntfrq() / 100;
    unsafe {
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) period, options(nomem, nostack));
    }
}

/// seL4 `setDeadline(deadline)`: program CNTP_CVAL_EL0 to an absolute counter
/// value (one-shot). Under VHE at EL2, CNTP_*_EL0 aliases CNTHP_*_EL2.
pub fn set_deadline_ticks(counter_deadline: u64) {
    unsafe {
        core::arch::asm!("msr cntp_cval_el0, {}", in(reg) counter_deadline, options(nomem, nostack));
    }
}

/// seL4 `ackDeadlineIRQ`: clear the timer condition before EOI (CNTP_CVAL to
/// max) so a level-triggered PPI deasserts.
pub fn ack_deadline() {
    unsafe {
        core::arch::asm!("msr cntp_cval_el0, {}", in(reg) u64::MAX, options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
    }
}

/// Full bring-up: GIC init + arm CNTP + unmask IRQs (DAIF.I). Call once at boot.
/// Per-CPU GICv2 interface setup for an AP: enable the banked CPU interface and
/// its priority mask. The distributor-side enables (SGI 1, CNTP/CNTV PPIs) are
/// global and already done by the BSP in `gic_init()`.
pub fn gic_init_cpu() {
    if gic_v3() {
        // Wake this core's redistributor and enable its SGI/PPI group0 lines.
        let core = crate::arch::aarch64::smp::this_cpu();
        unsafe {
            let r = gicr() + core * GICR_STRIDE;
            core::ptr::write_volatile((r + 0x14) as *mut u32, 0);
            let mut n = 0u32;
            while core::ptr::read_volatile((r + 0x14) as *const u32) & (1 << 2) != 0 {
                n += 1; if n > 1_000_000 { break; }
            }
            let sgi = r + 0x10000;
            core::ptr::write_volatile((sgi + 0x080) as *mut u32, 0);
            let p = (sgi + 0x400) as *mut u8;
            core::ptr::write_volatile(p.add(crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI as usize), 0);
            core::ptr::write_volatile(p.add(PPI_CNTP as usize), 0);
            core::ptr::write_volatile(p.add(PPI_CNTV as usize), 0);
            core::ptr::write_volatile((sgi + 0x100) as *mut u32,
                (1 << crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI) | (1 << PPI_CNTP) | (1 << PPI_CNTV));
            core::arch::asm!("msr icc_sre_el1, {}", in(reg) 7u64, options(nomem, nostack));
            core::arch::asm!("isb", options(nomem, nostack));
            core::arch::asm!("msr icc_pmr_el1, {}", in(reg) 0xffu64, options(nomem, nostack));
            core::arch::asm!("msr icc_bpr0_el1, {}", in(reg) 0u64, options(nomem, nostack));
            core::arch::asm!("msr icc_igrpen0_el1, {}", in(reg) 1u64, options(nomem, nostack));
            core::arch::asm!("isb", options(nomem, nostack));
        }
        return;
    }
    unsafe {
        core::ptr::write_volatile((gicc() + 0x004) as *mut u32, 0xff);
        core::ptr::write_volatile((gicc() + 0x008) as *mut u32, 0);
        core::ptr::write_volatile((gicc() + 0x000) as *mut u32, 1);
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
