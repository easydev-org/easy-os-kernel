//! riscv64 PLIC (Platform-Level Interrupt Controller) — QEMU virt at
//! 0x0c00_0000. The kernel runs in S-mode, so external device interrupts are
//! delivered as supervisor external interrupts (scause 0x8000_0000_0000_0009)
//! through the hart's S-mode PLIC context (context 2*hart + 1; context 0/2 are
//! the M-mode contexts). A ring-3 driver binds an IRQHandler (source number
//! from the DTB) to a Notification; `route(source)` enables that source for the
//! current hart's S-mode context.
#![allow(dead_code)]

pub const PLIC_BASE: usize = 0x0c00_0000;

#[inline(always)]
fn va(off: usize) -> usize { crate::arch::riscv64::paging::pa_to_va((PLIC_BASE + off) as u64) as usize }
#[inline]
fn priority_addr(src: u32) -> usize { va(4 * src as usize) }
/// Enable bits for hart `core`'s S-mode context (context 2*core + 1).
#[inline]
fn enable_base(core: usize) -> usize { va(0x2000 + 0x80 * (2 * (core & 7) + 1)) }
#[inline]
fn threshold_addr(core: usize) -> usize { va(0x20_0000 + 0x1000 * (2 * (core & 7) + 1)) }
#[inline]
fn claim_addr(core: usize) -> usize { threshold_addr(core) + 4 }

/// Enable source `src` for the given hart's S-mode context (priority 1,
/// threshold 0 so any pending source is delivered).
pub fn route_on(core: usize, src: u32) -> bool {
    if src == 0 || src >= 1024 { return false; }
    unsafe {
        let pa = priority_addr(src);
        let prio = core::ptr::read_volatile(pa as *const u32);
        if prio == 0 {
            core::ptr::write_volatile(pa as *mut u32, 1);
        }
        let eb = enable_base(core) as *mut u32;
        let word = (src / 32) as usize;
        let bit = 1u32 << (src % 32);
        let cur = core::ptr::read_volatile(eb.add(word));
        core::ptr::write_volatile(eb.add(word), cur | bit);
        core::ptr::write_volatile(threshold_addr(core) as *mut u32, 0);
        // Supervisor external interrupt enable (sie.SEIE = bit 9).
        core::arch::asm!("csrs sie, {}", in(reg) (1u64 << 9), options(nomem, nostack));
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
/// level-triggered behaviour; keep the call as the seL4 `setIRQTrigger` hook.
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
