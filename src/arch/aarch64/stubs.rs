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

pub mod vmm {
    pub fn dump_exit_log() {}
    pub fn cap_msr(_msr: u32) -> u64 { 0 }
    pub fn trap_io(_id: u64, _port: u16, _trap: bool) {}
    pub fn trap_msr(_id: u64, _msr: u32, _trap: bool) {}
    pub fn msr_passthrough(_id: u64, _msr: u32) {}
    pub fn msr_read(_msr: u32) -> u64 { 0 }
    pub fn msr_write(_msr: u32, _val: u64) {}
    pub fn vmxoff_core() {}
    pub fn create() -> Option<u64> { None }
    pub fn destroy(_id: u64) -> bool { false }
    pub fn vmwrite_field(_id: u64, _field: u32, _val: u64) -> bool { false }
    pub fn vmread_field(_id: u64, _field: u32) -> Option<u64> { None }
    pub fn exit_reason(_id: u64) -> Option<u64> { None }
    pub fn exit_qual(_id: u64) -> Option<u64> { None }
    pub fn host_cr3(_id: u64) -> Option<u64> { None }
    pub fn last_cr2(_id: u64) -> Option<u64> { None }
    pub fn last_pgs(_id: u64) -> Option<u64> { None }
    pub fn last_pkgs(_id: u64) -> Option<u64> { None }
    pub fn guest_rax(_id: u64) -> Option<u64> { None }
    pub fn guest_rbx(_id: u64) -> Option<u64> { None }
    pub fn guest_rcx(_id: u64) -> Option<u64> { None }
    pub fn guest_rdx(_id: u64) -> Option<u64> { None }
    pub fn guest_rsi(_id: u64) -> Option<u64> { None }
    pub fn guest_rdi(_id: u64) -> Option<u64> { None }
    pub fn guest_rbp(_id: u64) -> Option<u64> { None }
    pub fn guest_r8(_id: u64) -> Option<u64> { None }
    pub fn guest_r9(_id: u64) -> Option<u64> { None }
    pub fn guest_r10(_id: u64) -> Option<u64> { None }
    pub fn guest_r11(_id: u64) -> Option<u64> { None }
    pub fn guest_r12(_id: u64) -> Option<u64> { None }
    pub fn guest_r13(_id: u64) -> Option<u64> { None }
    pub fn guest_gpr(_id: u64, _idx: u64) -> Option<u64> { None }
    pub fn set_guest_gpr(_id: u64, _idx: u64, _val: u64) {}
    pub fn io_qual(_id: u64) -> Option<u64> { None }
    pub fn set_launched(_id: u64, _launched: bool) {}
    pub fn set_guest_esi(_id: u64, _esi: u64) {}
    pub fn set_guest_msr_shadow(_id: u64, _which: u32, _val: u64) {}
    pub fn run(_id: u64) -> Option<u64> { None }
    pub fn probe_revision() -> Option<u32> { None }
    pub fn set_tcb(_id: u64, _tcb: u64) -> bool { false }
    pub fn get_tcb(_id: u64) -> Option<u64> { None }
    pub fn inject_irq(_id: u64, _vector: u8) -> bool { false }
    pub fn fault_gpa(_id: u64) -> Option<u64> { None }
    pub fn ept_create() -> Option<u64> { None }
    pub fn ept_destroy(_root: u64) {}
    pub fn ept_map(_root: u64, _gpa: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
    pub fn ept_unmap(_root: u64, _gpa: u64) -> bool { false }
    pub fn ept_translate(_root: u64, _gpa: u64) -> Option<(u64, u64)> { None }
    pub fn set_eptp(_id: u64, _root: u64) -> bool { false }
    pub fn get_eptp(_id: u64) -> Option<u64> { None }
    pub fn iommu_create() -> Option<u64> { None }
    pub fn iommu_destroy(_root: u64) {}
    pub fn iommu_map(_root: u64, _iova: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
    pub fn iommu_unmap(_root: u64, _iova: u64) -> bool { false }
    pub fn iommu_translate(_root: u64, _iova: u64) -> Option<(u64, u64)> { None }
}

pub mod arch_asm {}
