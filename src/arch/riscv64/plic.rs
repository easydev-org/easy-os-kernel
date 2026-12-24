//! riscv64 PLIC (Platform-Level Interrupt Controller) — QEMU virt at
//! 0x0c00_0000. The kernel runs in M-mode, so external device interrupts are
//! delivered as machine external interrupts (mcause = 0x8000_0000_0000_000B).
//! A ring-3 driver binds an IRQHandler (source number from the DTB) to a
//! Notification; `route(source)` enables that source for the boot hart's
//! M-mode context and raises its priority above the threshold.
#![allow(dead_code)]

pub const PLIC_BASE: usize = 0x0c00_0000;
/// Hart 0 M-mode context (QEMU virt: context 0 = hart0 M, 1 = hart0 S, ...).
const CTX: usize = 0;

#[inline]
fn priority_base() -> usize { PLIC_BASE }
#[inline]
fn enable_base(core: usize) -> usize { PLIC_BASE + 0x2000 + 0x80 * (core & 7) + 0x20 * (CTX & 1) }
#[inline]
fn threshold_addr(core: usize) -> usize { PLIC_BASE + 0x20_0000 + 0x1000 * (2 * (core & 7) + (CTX & 1)) }
#[inline]
fn claim_addr(core: usize) -> usize { threshold_addr(core) + 4 }

/// Enable source `src` for the given hart's M-mode context (priority 1,
/// threshold 0 so any pending source is delivered).
pub fn route_on(core: usize, src: u32) -> bool {
    if src == 0 || src >= 1024 { return false; }
    unsafe {
        let prio = core::ptr::read_volatile((priority_base() + 4 * src as usize) as *const u32);
        if prio == 0 {
            core::ptr::write_volatile((priority_base() + 4 * src as usize) as *mut u32, 1);
        }
        let eb = enable_base(core) as *mut u32;
        let word = (src / 32) as usize;
        let bit = 1u32 << (src % 32);
        let cur = core::ptr::read_volatile(eb.add(word));
        core::ptr::write_volatile(eb.add(word), cur | bit);
        core::ptr::write_volatile(threshold_addr(core) as *mut u32, 0);
        // Machine external interrupt enable (mie.MEIE = bit 11).
        core::arch::asm!("csrs mie, {}", in(reg) (1u64 << 11), options(nomem, nostack));
        core::arch::asm!("fence iorw, iorw", options(nomem, nostack));
    }
    true
}

/// Route a source to the current hart.
pub fn route(src: u32) -> bool {
    route_on(crate::arch::riscv64::smp::this_cpu(), src)
}

/// Claim the highest-priority pending interrupt source (0 = none).
pub fn claim() -> u32 {
    let c = crate::arch::riscv64::smp::this_cpu();
    unsafe { core::ptr::read_volatile(claim_addr(c) as *const u32) }
}

/// Signal completion of source `src`.
pub fn complete(src: u32) {
    if src == 0 || src >= 1024 { return; }
    let c = crate::arch::riscv64::smp::this_cpu();
    unsafe { core::ptr::write_volatile(claim_addr(c) as *mut u32, src) }
}


/// Configure the PLIC trigger type for `src`: QEMU's PLIC has fixed
/// level-triggered behaviour; the register at 0x1000 + 4*src (trigger type) is
/// only present in the PLIC spec v1.0.0 draft and is ignored by QEMU. Keep the
/// call as the seL4 `setIRQTrigger` hook so the invocation behaves consistently.
pub fn set_trigger(src: u32, _edge: bool) -> bool {
    if src == 0 || src >= 1024 { return false; }
    true
}

/// Disable source `src` for the current hart (seL4 IRQ clear/unroute).
pub fn disable(src: u32) {
    if src == 0 || src >= 1024 { return; }
    let c = crate::arch::riscv64::smp::this_cpu();
    unsafe {
        let eb = enable_base(c) as *mut u32;
        let word = (src / 32) as usize;
        let bit = 1u32 << (src % 32);
        let cur = core::ptr::read_volatile(eb.add(word));
        core::ptr::write_volatile(eb.add(word), cur & !bit);
        core::arch::asm!("fence iorw, iorw", options(nomem, nostack));
    }
}
