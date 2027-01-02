//! riscv64 implementation of the core Arch interface.
use crate::arch::interface::{Arch, map};

pub struct Riscv64;

impl Arch for Riscv64 {

    const PAGE: u64 = crate::arch::riscv64::paging::PAGE;

    fn map_page(space: u64, vaddr: u64, paddr: u64, perms: u64) {
        let mut flags = crate::arch::riscv64::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::arch::riscv64::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::arch::riscv64::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        crate::arch::riscv64::paging::map_page_alloc(space, vaddr, paddr, flags);
    }
    fn map_page_existing(space: u64, vaddr: u64, paddr: u64, perms: u64) -> bool {
        use crate::arch::riscv64::paging as pg;
        let mut flags = pg::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= pg::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= pg::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= pg::PTE_NX; }
        pg::map_page(space, vaddr, paddr, flags)
    }
    fn init_vspace_root(base: u64) -> bool { crate::arch::riscv64::paging::init_vspace_root(base) }
    fn missing_leaf_bits(space: u64, vaddr: u64, size: u64) -> Option<u64> {
        crate::arch::riscv64::paging::missing_leaf_bits(space, vaddr, size)
    }
    fn table_parent_missing_bits(space: u64, level: u64, vaddr: u64) -> Option<u64> {
        crate::arch::riscv64::paging::table_parent_missing_bits(space, level, vaddr)
    }
    fn map_page_size(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64, size: u64) -> bool {
        let mut flags = crate::arch::riscv64::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::arch::riscv64::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::arch::riscv64::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        // seL4 riscv vm_attributes: riscvExecuteNever = bit0.
        if attrs & crate::abi::vm_attr::EXECUTE_NEVER != 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        crate::arch::riscv64::paging::map_page_size(space, vaddr, paddr, flags, size)
    }
    fn map_device_page(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64) -> bool {
        use crate::arch::interface::map;
        if vaddr & 0xfff != 0 || paddr & 0xfff != 0 { return false; }
        // seL4 makeUserPTE: executable = !riscvExecuteNever && cap_read.
        let exec = perms & map::READ != 0 && attrs & crate::abi::vm_attr::EXECUTE_NEVER == 0;
        crate::arch::riscv64::paging::map_device_user_attrs(space, vaddr, paddr,
            perms & map::WRITE != 0, exec, attrs)
    }
    fn unmap_frame_sized(space: u64, frame: u64, size: u64) -> usize {
        crate::arch::riscv64::paging::unmap_frame_sized(space, frame, size)
    }
    fn split_huge(space: u64, vaddr: u64) -> bool { crate::arch::riscv64::paging::split_huge(space, vaddr) }
    fn probe_mapped_size(space: u64, vaddr: u64) -> u64 { crate::arch::riscv64::paging::probe_mapped_size(space, vaddr) }
    fn send_tlb_shootdown(core: usize) { crate::arch::riscv64::smp::send_tlb_shootdown(core) }
    fn unmap_frame(space: u64, frame: u64) -> usize { crate::arch::riscv64::paging::unmap_frame(space, frame) }
    fn unmap_va(space: u64, vaddr: u64) -> bool { crate::arch::riscv64::paging::unmap_va(space, vaddr) }
    fn protect_va(space: u64, vaddr: u64, perms: u64, attrs: u64) -> bool {
        let mut flags = crate::arch::riscv64::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::arch::riscv64::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::arch::riscv64::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        if attrs & crate::abi::vm_attr::EXECUTE_NEVER != 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        crate::arch::riscv64::paging::protect_va(space, vaddr, flags)
    }
    fn new_kernel_space() -> u64 { crate::arch::riscv64::paging::new_kernel_space() }
    fn read_space() -> u64 { crate::arch::riscv64::paging::read_cr3() }
    fn free_user_space(space: u64) { crate::arch::riscv64::paging::free_user_space(space) }
    fn pt_table_at(space: u64, level: u64, vaddr: u64) -> Option<u64> { crate::arch::riscv64::paging::pt_table_at(space, level, vaddr) }
    fn attach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool { crate::arch::riscv64::paging::attach_table(space, level, vaddr, child_pa) }
    fn detach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool { crate::arch::riscv64::paging::detach_table(space, level, vaddr, child_pa) }
    fn attach_table_auto(space: u64, vaddr: u64, child_pa: u64) -> Option<u64> { crate::arch::riscv64::paging::attach_table_auto(space, vaddr, child_pa) }
    fn detach_table_auto(space: u64, vaddr: u64, child_pa: u64) -> bool { crate::arch::riscv64::paging::detach_table_auto(space, vaddr, child_pa) }
    fn resolve_leaf(space: u64, vaddr: u64) -> Option<(u64, u64, bool)> { crate::arch::riscv64::paging::resolve_leaf(space, vaddr) }

    fn tlb_flush_all() { unsafe { core::arch::asm!("sfence.vma", options(nomem, nostack)); } }
    fn counter() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("rdtime {}", out(reg) v, options(nomem, nostack)); }
        v
    }
    fn counter_hz() -> u64 { crate::arch::riscv64::boot::timebase_hz() }
    fn set_deadline_ticks(counter_deadline: u64) { crate::arch::riscv64::timer::set_deadline_ticks(counter_deadline); }
}
