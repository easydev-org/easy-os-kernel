//! aarch64 SMP / per-CPU — single-core focused; same API as x86 smp.rs.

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
    let mpidr: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
    (mpidr & 0xff) as usize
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
pub fn enable_lapic_timer(_vec: u32) { crate::arch::aarch64::timer::init(100); }
pub fn map_lapic() {}
pub fn enable_lapic() {}
pub fn apic_id_from_lapic() -> Option<u8> { None }
pub fn wake_core(_core: usize) {}
pub fn set_gs_core(_core: usize) {}
pub fn set_syscall_rsp(_core: usize, _top: u64) {}
pub fn gs_rsp_addr(_core: usize) -> u64 { 0 }
pub fn bring_up(_ids: &[u8], _bsp_id: u8) -> usize { 1 }
