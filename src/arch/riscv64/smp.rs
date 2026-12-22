//! riscv64 SMP / per-CPU — single-core focused; same API as aarch64 smp.rs.
pub const MAX_CPUS: usize = 8;
pub struct Pad64<T>(pub T);
pub static TICKS: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] =
    [const { Pad64(core::sync::atomic::AtomicU64::new(0)) }; MAX_CPUS];
pub static AP_STAGE: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] =
    [const { Pad64(core::sync::atomic::AtomicU64::new(0)) }; MAX_CPUS];
pub static CORE_WORK: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] =
    [const { Pad64(core::sync::atomic::AtomicU64::new(0)) }; MAX_CPUS];
pub static AP_GO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn this_cpu() -> usize {
    let id: u64;
    unsafe { core::arch::asm!("csrr {}, mhartid", out(reg) id, options(nomem, nostack)) };
    (id & 0xff) as usize
}
pub fn this_cpu_ap() -> usize { this_cpu() }
pub fn bsp_id() -> u8 { 0 }
pub fn lapic_eoi() {}
pub fn bump_core_work(core: usize) {
    let v = CORE_WORK[core & (MAX_CPUS - 1)].0.load(core::sync::atomic::Ordering::Relaxed);
    CORE_WORK[core & (MAX_CPUS - 1)].0.store(v.wrapping_add(1), core::sync::atomic::Ordering::Relaxed);
}
pub fn core_work(core: usize) -> u64 { CORE_WORK[core & (MAX_CPUS - 1)].0.load(core::sync::atomic::Ordering::Relaxed) }
pub fn cores_active() -> usize { 1 }
pub fn enable_lapic_timer(_vec: u32) { crate::arch::riscv64::timer::init(100); }
pub fn map_lapic() {}
pub fn enable_lapic() {}
pub fn apic_id_from_lapic() -> Option<u8> { None }
pub fn wake_core(_core: usize) {}
pub fn set_gs_core(_core: usize) {}
pub fn set_syscall_rsp(_core: usize, _top: u64) {}
pub fn gs_rsp_addr(_core: usize) -> u64 { 0 }
pub static AP_ONLINE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
pub fn online_cores() -> usize { 1 + AP_ONLINE.load(core::sync::atomic::Ordering::SeqCst) }

#[repr(C, align(16))]
pub struct ApStack(pub [u8; 32768]);
#[no_mangle]
#[used]
pub static mut AP_STACKS: [ApStack; MAX_CPUS] = [const { ApStack([0u8; 32768]) }; MAX_CPUS];

pub fn bring_up(_ids: &[u8], _bsp_id: u8) -> usize { 1 }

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

pub fn clear_ipi() {
    let c = crate::arch::riscv64::smp::this_cpu();
    unsafe { core::ptr::write_volatile((CLINT + 4 * c) as *mut u32, 0); }
}

/// Flush this hart's TLB for the current address space (called from the MSI
/// trap handler and the local mutation path).
pub fn tlb_shootdown_flush() {
    unsafe { core::arch::asm!("sfence.vma", options(nomem, nostack)); }
}
