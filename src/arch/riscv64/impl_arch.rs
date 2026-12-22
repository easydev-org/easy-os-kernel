//! riscv64 implementation of the core Arch interface.
use crate::arch::interface::{Arch, map};

pub struct Riscv64;

impl Arch for Riscv64 {
    fn enable_interrupts() { crate::arch::riscv64::cpu::enable_interrupts() }
    fn disable_interrupts() { crate::arch::riscv64::cpu::disable_interrupts() }
    fn interrupts_enabled() -> bool { crate::arch::riscv64::cpu::interrupts_enabled() }
    fn this_cpu() -> usize { crate::arch::riscv64::smp::this_cpu() }

    const PAGE: u64 = crate::arch::riscv64::paging::PAGE;

    fn map_page(space: u64, vaddr: u64, paddr: u64, perms: u64) {
        let mut flags = crate::arch::riscv64::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::arch::riscv64::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::arch::riscv64::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        crate::arch::riscv64::paging::map_page(space, vaddr, paddr, flags);
    }
    fn map_page_size(space: u64, vaddr: u64, paddr: u64, perms: u64, size: u64) -> bool {
        let mut flags = crate::arch::riscv64::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::arch::riscv64::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::arch::riscv64::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        crate::arch::riscv64::paging::map_page_size(space, vaddr, paddr, flags, size)
    }
    fn unmap_frame_sized(space: u64, frame: u64, size: u64) -> usize {
        crate::arch::riscv64::paging::unmap_frame_sized(space, frame, size)
    }
    fn split_huge(space: u64, vaddr: u64) -> bool { crate::arch::riscv64::paging::split_huge(space, vaddr) }
    fn probe_mapped_size(space: u64, vaddr: u64) -> u64 { crate::arch::riscv64::paging::probe_mapped_size(space, vaddr) }
    fn send_tlb_shootdown(core: usize) { crate::arch::riscv64::smp::send_tlb_shootdown(core) }
    fn unmap_frame(space: u64, frame: u64) -> usize { crate::arch::riscv64::paging::unmap_frame(space, frame) }
    fn unmap_va(space: u64, vaddr: u64) -> bool { crate::arch::riscv64::paging::unmap_va(space, vaddr) }
    fn protect_va(space: u64, vaddr: u64, perms: u64) -> bool {
        let mut flags = crate::arch::riscv64::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::arch::riscv64::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::arch::riscv64::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::arch::riscv64::paging::PTE_NX; }
        crate::arch::riscv64::paging::protect_va(space, vaddr, flags)
    }
    fn new_kernel_space() -> u64 { crate::arch::riscv64::paging::new_kernel_space() }
    fn read_space() -> u64 { crate::arch::riscv64::paging::read_cr3() }
    fn free_user_space(space: u64) { crate::arch::riscv64::paging::free_user_space(space) }
    fn pt_table_at(space: u64, level: u64, vaddr: u64) -> Option<u64> { crate::arch::riscv64::paging::pt_table_at(space, level, vaddr) }
    fn attach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool { crate::arch::riscv64::paging::attach_table(space, level, vaddr, child_pa) }

    fn region_va_base() -> u64 { crate::arch::riscv64::user::REGION_VA_BASE }
    fn tlb_flush_all() { unsafe { core::arch::asm!("sfence.vma", options(nomem, nostack)); } }
    fn shared_va_base() -> u64 { crate::arch::riscv64::user::SHARED_VA_BASE }
    fn shared_va_stride() -> u64 { crate::arch::riscv64::user::SHARED_VA_STRIDE }

    fn frame_va_base_2m() -> u64 { 0x20_8000_0000u64 }
    fn frame_va_base_1g() -> u64 { 0x30_0000_0000u64 }
        fn slot_window(i: u64) -> Option<(u64, u64)> { crate::arch::riscv64::platform::slot_window(i) }    fn counter() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("rdtime {}", out(reg) v, options(nomem, nostack)); }
        v
    }
    fn counter_hz() -> u64 { 10_000_000 }
}
