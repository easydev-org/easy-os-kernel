//! x86_64 implementation of the core [`Arch`] interface.
//!
//! Pure delegation to the x86 modules; the only logic is translating the
//! arch-neutral `map::` permission bits into x86 PTE flags. This is the seL4-style
//! "arch implementation" the generic core reaches through the trait.

use crate::arch::Arch;

pub struct X86_64;

impl Arch for X86_64 {
    fn enable_interrupts() {
        crate::cpu::enable_interrupts();
    }
    fn disable_interrupts() {
        crate::cpu::disable_interrupts();
    }
    fn interrupts_enabled() -> bool {
        crate::cpu::interrupts_enabled()
    }

    fn this_cpu() -> usize {
        crate::smp::this_cpu()
    }

    const PAGE: u64 = crate::paging::PAGE;

    fn map_page(space: u64, vaddr: u64, paddr: u64, perms: u64) {
        use crate::arch::interface::map;
        let mut flags = crate::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 {
            flags |= crate::paging::PTE_WRITE;
        }
        if perms & map::USER != 0 {
            flags |= crate::paging::PTE_USER;
        }
        if perms & map::EXEC == 0 {
            flags |= crate::paging::PTE_NX;
        }
        crate::paging::map_page(space, vaddr, paddr, flags);
    }
    fn map_page_size(space: u64, vaddr: u64, paddr: u64, perms: u64, size: u64) -> bool {
        use crate::arch::interface::map;
        let mut flags = crate::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::paging::PTE_NX; }
        crate::paging::map_page_size(space, vaddr, paddr, flags, size)
    }
    fn unmap_frame_sized(space: u64, frame: u64, size: u64) -> usize {
        crate::paging::unmap_frame_sized(space, frame, size)
    }
    fn split_huge(space: u64, vaddr: u64) -> bool { crate::paging::split_huge(space, vaddr) }
    fn probe_mapped_size(space: u64, vaddr: u64) -> u64 {
        crate::paging::probe_mapped_size(space, vaddr)
    }
    fn send_tlb_shootdown(core: usize) {
        crate::arch::x86_64::smp::send_tlb_shootdown(core)
    }
    fn unmap_frame(space: u64, frame: u64) -> usize {
        crate::paging::unmap_frame(space, frame)
    }
    fn unmap_va(space: u64, vaddr: u64) -> bool {
        crate::paging::unmap_va(space, vaddr)
    }
    fn protect_va(space: u64, vaddr: u64, perms: u64) -> bool {
        use crate::arch::interface::map;
        let mut flags = crate::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::paging::PTE_NX; }
        crate::paging::protect_va(space, vaddr, flags)
    }
    fn new_kernel_space() -> u64 {
        crate::paging::new_kernel_space()
    }
    fn read_space() -> u64 {
        crate::paging::read_cr3()
    }
    fn free_user_space(space: u64) {
        crate::paging::free_user_space(space);
    }
    fn pt_table_at(space: u64, level: u64, vaddr: u64) -> Option<u64> {
        crate::paging::pt_table_at(space, level, vaddr)
    }
    fn attach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
        crate::paging::attach_table(space, level, vaddr, child_pa)
    }

    fn region_va_base() -> u64 {
        crate::user::REGION_VA_BASE
    }
    fn tlb_flush_all() {
        // Reload CR3 (no PCID tag) to flush the non-global TLB for the current space.
        unsafe { crate::arch::x86_64::paging::load_cr3(crate::arch::x86_64::paging::read_cr3() & !0xfff); }
    }
    fn shared_va_base() -> u64 {
        crate::user::SHARED_VA_BASE
    }
    fn shared_va_stride() -> u64 {
        crate::user::SHARED_VA_STRIDE
    }

    fn frame_va_base_2m() -> u64 { 0x82_0000_0000u64 }
    fn frame_va_base_1g() -> u64 { 0x88_0000_0000u64 }
        fn slot_window(i: u64) -> Option<(u64, u64)> {
        crate::platform::slot_window(i)
    }
    fn counter() -> u64 {
        let lo: u32; let hi: u32;
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
        ((hi as u64) << 32) | lo as u64
    }
    fn counter_hz() -> u64 { crate::cpu::tsc_hz() }
}
