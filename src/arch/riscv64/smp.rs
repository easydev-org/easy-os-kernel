//! riscv64 SMP / per-CPU — single-core focused; same API as aarch64 smp.rs.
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
    let id: u64;
    unsafe { core::arch::asm!("csrr {}, mhartid", out(reg) id, options(nomem, nostack)) };
    (id & 0xff) as usize
}
pub fn enable_lapic_timer_periodic(_vec: u32) { crate::arch::riscv64::timer::init(100); }
pub fn enable_lapic_timer(_vec: u32) { crate::arch::riscv64::timer::init(100); }
pub fn set_gs_core(_core: usize) {}
pub fn gs_rsp_addr(_core: usize) -> u64 { 0 }
pub static AP_ONLINE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
pub fn online_cores() -> usize { 1 + AP_ONLINE.load(core::sync::atomic::Ordering::SeqCst) }

#[repr(C, align(16))]
pub struct ApStack(pub [u8; 32768]);
/// AP boot stacks; written by the assembler entry before Rust runs, then
/// owned per-core. SyncCell gives a stable symbol address for the asm.
#[no_mangle]
#[used]
pub static AP_STACKS: crate::sync::SyncCell<[ApStack; MAX_CPUS]> = crate::sync::SyncCell::new([const { ApStack([0u8; 32768]) }; MAX_CPUS]);

/// TLB shootdown IPI = machine software interrupt (MSI), mcause
/// 0x8000_0000_0000_0003. Delivered by writing CLINT MSIP bit 0 of the target
/// hart (CLINT @ 0x0200_0000 + 4*hart).
pub const CLINT: usize = 0x0200_0000;
pub const MSI_CAUSE: u64 = 0x8000_0000_0000_0003;

/// True once the CLINT IPI path is usable (set at boot on the BSP).
pub static IPI_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn init_ipi() {
    // Enable machine software interrupt (mie.MSIE = bit 3) and mark ready.
    unsafe { core::arch::asm!("csrs mie, {}", in(reg) (1u64 << 3), options(nomem, nostack)); }
    IPI_READY.store(true, core::sync::atomic::Ordering::SeqCst);
}

pub fn send_tlb_shootdown(core: usize) {
    if !IPI_READY.load(core::sync::atomic::Ordering::Relaxed) { return; }
    if core >= MAX_CPUS { return; }
    if crate::arch::riscv64::sbi::available() {
        // SBI send_ipi(hart_mask, hart_mask_base): bit `core` of the mask.
        crate::arch::riscv64::sbi::send_ipi(1u64 << (core & 63), 0);
        return;
    }
    unsafe {
        core::ptr::write_volatile((CLINT + 4 * core) as *mut u32, 1);
    }
}

/// Send a reschedule IPI (machine software interrupt) to `core`.
pub fn send_resched_ipi(core: usize) {
    if !IPI_READY.load(core::sync::atomic::Ordering::Relaxed) { return; }
    if core >= MAX_CPUS { return; }
    if crate::arch::riscv64::sbi::available() {
        crate::arch::riscv64::sbi::send_ipi(1u64 << (core & 63), 0);
        return;
    }
    unsafe { core::ptr::write_volatile((CLINT + 4 * core) as *mut u32, 1); }
}

pub fn clear_ipi() {
    let c = crate::arch::riscv64::smp::this_cpu();
    unsafe { core::ptr::write_volatile((CLINT + 4 * c) as *mut u32, 0); }
}

/// Flush this hart's TLB for the current address space (called from the MSI
/// trap handler and the local mutation path).
pub fn tlb_shootdown_flush() {
    unsafe { core::arch::asm!("sfence.vma", options(nomem, nostack)); }
}
