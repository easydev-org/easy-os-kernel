//! aarch64 stubs for x86-only subsystems — signatures MATCH arch/x86_64 exactly so
//! shared core code compiles unchanged. No-op / None (x86 hardware absent on arm).
#![allow(dead_code)]

pub mod gdt {
    pub fn init() {}
    pub fn tss_rsp0_addr(_core: usize) -> u64 { 0 }
}

pub mod idt {
    pub fn init() {}
}

pub mod ioapic {
    pub fn init() {}
    /// On aarch64 the "IRQ line" is a GIC INTID; route = enable the SPI.
    pub fn route(gsi: u32, _vector: u8) -> bool { crate::arch::aarch64::timer::gic_route(gsi) }
}


pub mod arch_asm {}
