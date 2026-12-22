//! aarch64 stubs for x86-only subsystems — signatures MATCH arch/x86_64 exactly so
//! shared core code compiles unchanged. No-op / None (x86 hardware absent on arm).

pub mod gdt {
    pub const KCODE: u16 = 0;
    pub const KDATA: u16 = 0;
    pub fn init() {}
    pub fn set_rsp0_for(_core: usize, _top: u64) {}
    pub fn tss_rsp0_addr(_core: usize) -> u64 { 0 }
    pub fn tss_base() -> u64 { 0 }
    pub fn tss_base_sel() -> (u64, u16) { (0, 0) }
    pub fn tss_sel(_core: usize) -> u16 { 0 }
    pub fn adopt_kernel_gdt() {}
    pub fn copy_gdt_to(_core: usize) {}
    pub fn load_tr() {}
    pub fn set_rsp0(_top: u64) {}
}

pub mod idt {
    pub struct CallDesc {
        pub send_ep: u64, pub reply_ep: u64,
        pub in_words: u64, pub in_nwords: u64,
        pub in_caps: u64, pub in_ncaps: u64,
        pub out_words: u64, pub out_nwords: u64,
        pub out_caps: u64, pub out_ncaps: u64,
    }
    pub fn init() {}
    pub fn reload() {}
}

pub mod ioapic {
    pub fn init() {}
    /// On aarch64 the "IRQ line" is a GIC INTID; route = enable the SPI.
    pub fn route(gsi: u32, _vector: u8) -> bool { crate::arch::aarch64::timer::gic_route(gsi) }
}

pub mod acpi {
    pub fn init(_rsdp: u64) -> bool { false }
}

pub mod vmx {
    pub fn init() -> bool { false }
}

pub mod arch_asm {}
