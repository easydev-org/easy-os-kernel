//! aarch64 SMP / per-CPU — single-core focused; same API as x86 smp.rs.
#![allow(dead_code)]

pub const MAX_CPUS: usize = 8;
/// BootInfo numNodes (seL4 CONFIG_MAX_NUM_NODES): 1 in a UP build
/// (`--cfg easyos_up`, matching x86_64), else MAX_CPUS.
pub const NUM_NODES: usize = if cfg!(easyos_up) { 1 } else { MAX_CPUS };
pub struct Pad64<T>(pub T);

pub static AP_STAGE: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] =
    [const { Pad64(core::sync::atomic::AtomicU64::new(0)) }; MAX_CPUS];
pub static AP_GO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static AP_READY_ANY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn this_cpu() -> usize {
    let mpidr: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
    (mpidr & 0xff) as usize
}
pub fn enable_lapic_timer_periodic(_vec: u32) { crate::arch::aarch64::timer::init(100); }
pub fn enable_lapic_timer(_vec: u32) { crate::arch::aarch64::timer::init(100); }
pub fn set_gs_core(_core: usize) {}
pub fn gs_rsp_addr(_core: usize) -> u64 { 0 }
/// Number of APs that have finished their per-core bring-up.
pub static AP_ONLINE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
pub fn online_cores() -> usize { 1 + AP_ONLINE.load(core::sync::atomic::Ordering::SeqCst) }

/// Per-core kernel stacks for APs (32 KiB each). BSP uses `_stack_top` from the
/// linker script; APs pick their slot from MPIDR in `_start` before any Rust runs.
#[repr(C, align(16))]
pub struct ApStack(pub [u8; 32768]);
/// AP boot stacks; written by the assembler entry before Rust runs, then
/// owned per-core. SyncCell gives a stable symbol address for the asm.
#[no_mangle]
#[used]
pub static AP_STACKS: crate::sync::SyncCell<[ApStack; MAX_CPUS]> = crate::sync::SyncCell::new([const { ApStack([0u8; 32768]) }; MAX_CPUS]);
/// TLB shootdown SGI (GICv2 software-generated interrupt). The IRQ handler in
/// entry.rs recognizes this INTID and invalidates the local TLB for the current
/// address space (`tlbi vmalle1`).
pub const TLB_SHOOTDOWN_SGI: u32 = 1;
/// Reschedule SGI (cross-core wakeup).
pub const RESCHED_SGI: u32 = 2;

/// Send a reschedule SGI to `core`.
pub fn send_resched_ipi(core: usize) {
    if !SGI_READY.load(core::sync::atomic::Ordering::Relaxed) { return; }
    if core >= MAX_CPUS { return; }
    let target = 1u32 << (core & 7);
    unsafe {
        core::arch::asm!("dsb sy", options(nomem, nostack));
        if crate::arch::aarch64::timer::gic_v3() {
            let val: u64 = (target as u64) | ((RESCHED_SGI as u64) << 24);
            core::arch::asm!("msr icc_sgi0r_el1, {}", in(reg) val, options(nomem, nostack));
        } else {
            core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(0x0800_0000 + 0xF00) as usize) as *mut u32, target << 16 | RESCHED_SGI);
        }
        core::arch::asm!("dsb sy", options(nomem, nostack));
    }
}

/// seL4 `arch_ipi_send_target(CORE_IRQ_TO_IRQT(0, irq), BIT(target))`:
/// send SGI `irq` (0..15) to the single CPU `target`.
pub fn send_sgi(target: usize, irq: u32) {
    if target >= MAX_CPUS || irq > 15 { return; }
    let target_mask = 1u32 << (target & 7);
    unsafe {
        core::arch::asm!("dsb sy", options(nomem, nostack));
        if crate::arch::aarch64::timer::gic_v3() {
            let val: u64 = (target_mask as u64) | ((irq as u64) << 24);
            core::arch::asm!("msr icc_sgi0r_el1, {}", in(reg) val, options(nomem, nostack));
        } else {
            core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(0x0800_0000 + 0xF00) as usize) as *mut u32,
                target_mask << 16 | (irq & 0xf));
        }
        core::arch::asm!("dsb sy", options(nomem, nostack));
    }
}

/// True once the GIC CPU interface is up (SGI sends are meaningful).
pub static SGI_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Send an SGI TLB shootdown to `core` (GICv2: write GICD_SGIR with the target
/// CPU list — the MPIDR affinity level-0 bits of the destination). The target's
/// IRQ handler runs `tlb_shootdown_flush`. No-op until the GIC is initialised.
pub fn send_tlb_shootdown(core: usize) {
    if !SGI_READY.load(core::sync::atomic::Ordering::Relaxed) { return; }
    if core >= MAX_CPUS { return; }
    // GICD_SGIR (0xF00): TargetListFilter=0b00 (use CPU list in bits 23:16),
    // SGIINTID=TLB_SHOOTDOWN_SGI in bits 3:0. Each core is addressed by its bit
    // `core` in the CPU list (GICv2 "list of CPUs" encoding: bit N = CPU N).
    // GICv2 GICD_SGIR: TargetListFilter=00 (list of targets in bits 23:16).
    // Each CPU interface is addressed by its own ID bit (cpu interface ID ==
    // MPIDR.aff0 on qemu virt, i.e. the core index).
    let target = 1u32 << (core & 7);
    unsafe {
        core::arch::asm!("dsb sy", options(nomem, nostack));
        if crate::arch::aarch64::timer::gic_v3() {
            // GICv3: group0 SGI via ICC_SGI0R_EL1 (TargetList = aff0 bitmap,
            // INTID in bits 27:24).
            let val: u64 = (target as u64) | ((TLB_SHOOTDOWN_SGI as u64) << 24);
            core::arch::asm!("msr icc_sgi0r_el1, {}", in(reg) val, options(nomem, nostack));
        } else {
            core::ptr::write_volatile((crate::arch::aarch64::paging::pa_to_va(0x0800_0000 + 0xF00) as usize) as *mut u32, target << 16 | TLB_SHOOTDOWN_SGI);
        }
        core::arch::asm!("dsb sy", options(nomem, nostack));
    }
}

/// Flush this core's TLB entries for the current address space (called from the
/// SGI IRQ handler and the local mutation path).
pub fn tlb_shootdown_flush() {
    unsafe {
        core::arch::asm!(
            "dsb ish", "tlbi vmalle1", "dsb ish", "isb",
            options(nomem, nostack)
        );
    }
}
