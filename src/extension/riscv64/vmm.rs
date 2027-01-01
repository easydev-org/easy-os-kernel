//! riscv64 seL4-aligned platform helpers: G-stage (IOMMU) root management.
//!
//! seL4 riscv64 has **no VCPU object type** (`seL4_RISCV_VCPU` does not exist;
//! the riscv object types are 4K/Mega/Giga page and PageTable only). The former
//! easyos H-extension VCPU mechanism (`Vcpu`, pseudo-VMCS fields, `run`,
//! `inject_irq`, guest GPR access) has been removed so the riscv ABI matches
//! seL4. What remains here are the G-stage page-table helpers used by the
//! IOSpace object and the IOMMU hooks shared by generic kernel code.
#![allow(dead_code)]

/// G-stage root creation/destruction (hgatp Sv39x4 root).
pub fn ept_create() -> Option<u64> { crate::extension::riscv64::stage2::create_root() }
pub fn ept_destroy(root: u64) { crate::extension::riscv64::stage2::destroy_root(root) }
pub fn ept_destroy_children(root: u64) { crate::extension::riscv64::stage2::destroy_root_children(root) }
pub fn ept_map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::extension::riscv64::stage2::map(root, gpa, hpa, size, perms)
}
pub fn ept_unmap(root: u64, gpa: u64) -> bool { crate::extension::riscv64::stage2::unmap(root, gpa) }
pub fn ept_translate(root: u64, gpa: u64) -> Option<(u64, u64)> { crate::extension::riscv64::stage2::translate(root, gpa) }

/// IOSpace / IOMMU helpers.
pub fn iommu_create() -> Option<u64> { crate::extension::riscv64::iommu::create() }
pub fn iommu_destroy(root: u64) { crate::extension::riscv64::iommu::destroy(root) }
pub fn iommu_map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::extension::riscv64::iommu::map(root, iova, hpa, size, perms)
}
pub fn iommu_unmap(root: u64, iova: u64) -> bool { crate::extension::riscv64::iommu::unmap(root, iova) }
pub fn iommu_translate(root: u64, iova: u64) -> Option<(u64, u64)> { crate::extension::riscv64::iommu::translate(root, iova) }
pub fn iommu_attach(root: u64, rid: u16) -> bool { crate::extension::riscv64::iommu::attach_device(root, rid) }
pub fn iommu_context(root: u64, rid: u16) -> Option<(bool, u64, u64)> { crate::extension::riscv64::iommu::context_entry(root, rid) }
pub fn iommu_platform_attach_at(root: u64, base: u64) -> bool { crate::extension::riscv64::iommu::platform_attach_at(root, base) }

// ---------------------------------------------------------------------------
// Generic-code hooks: seL4 riscv has no VCPU object type, so every VCPU /
// VM-entry operation is unavailable (create returns None, invocations fail).
// These no-op stubs keep the shared kernel modules linking without adding any
// riscv VCPU ABI.
// ---------------------------------------------------------------------------
pub const VMFAIL: u64 = 0xFFFF;

pub fn create() -> Option<u64> { None }
pub fn destroy(_id: u64) -> bool { false }
pub fn set_tcb(_id: u64, _tcb_id: u64) -> bool { false }
pub fn get_tcb(_id: u64) -> Option<u64> { None }
pub fn vmread_field(_id: u64, _field: u32) -> Option<u64> { None }
pub fn vmwrite_field(_id: u64, _field: u32, _val: u64) -> bool { false }
pub fn write_registers(_id: u64, _regs: &[u64; 15]) -> bool { false }
pub fn write_registers_from_mr(_id: u64, _tid: usize) -> bool { false }
pub fn set_io_bitmap(_id: u64, _low: u16, _high: u16, _trap: bool) -> bool { false }
pub fn set_ept_root(_id: u64, _root: u64, _obj: u64) -> bool { false }
pub fn set_guest_msr_shadow(_id: u64, _which: u32, _val: u64) {}
pub fn get_guest_msr_shadow(_id: u64, _which: u32) -> Option<u64> { None }
pub fn inject_irq(_id: u64, _vector: u8) -> bool { false }
pub fn prepare_vmenter(_id: u64, _a: u64, _b: u64, _c: u64) {}
pub fn run(_id: u64) -> Option<u64> { None }
pub fn exit_reason(_id: u64) -> Option<u64> { None }
pub fn exit_qual(_id: u64) -> Option<u64> { None }
pub fn exit_instruction_len(_id: u64) -> Option<u64> { None }
pub fn fault_gpa(_id: u64) -> Option<u64> { None }
pub fn guest_rip(_id: u64) -> Option<u64> { None }
pub fn guest_rflags(_id: u64) -> Option<u64> { None }
pub fn guest_cr3(_id: u64) -> Option<u64> { None }
pub fn guest_int_state(_id: u64) -> Option<u64> { None }
pub fn guest_primary_controls(_id: u64) -> Option<u64> { None }
pub fn guest_entry_int_info(_id: u64) -> Option<u64> { None }
pub fn read_guest_gprs(_id: u64) -> [u64; 15] { [0; 15] }

// x86-only VT-d IOPageTable / IOSpace operations (unreachable on riscv).
pub fn iommu_map_iopt(_rid: u16, _did: u16, _ioaddr: u64, _table_pa: u64) -> Result<u8, u64> {
    Err(crate::abi::SE_ILLEGAL_OPERATION)
}
pub fn iommu_map_iopage(_rid: u16, _ioaddr: u64, _hpa: u64, _write: bool, _read: bool) -> Result<(), u64> {
    Err(crate::abi::SE_ILLEGAL_OPERATION)
}
pub fn iommu_unmap_iopage(_rid: u16, _ioaddr: u64, _pa: u64) {}
pub fn iommu_delete_iopt(_rid: u16, _ioaddr: u64, _level: u8, _table_pa: u64) {}
pub fn iommu_unmap_context(_rid: u16) {}

pub fn vcpu_read_reg(_id: u64, _field: u32) -> Option<u64> { None }
pub fn vcpu_write_reg(_id: u64, _field: u32, _val: u64) -> bool { false }
pub fn inject_irq_mr0(_id: u64, _mr0: u64) -> Result<(), u64> { Err(crate::abi::SE_ILLEGAL_OPERATION) }
pub fn ack_vppi(_id: u64, _irq: u64) -> Result<(), u64> { Err(crate::abi::SE_ILLEGAL_OPERATION) }

pub fn clear_eptp(_id: u64) {}

pub fn vcpu_valid(_id: u64) -> bool { false }
