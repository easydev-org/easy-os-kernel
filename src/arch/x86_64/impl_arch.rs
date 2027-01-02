//! x86_64 implementation of the core [`Arch`] interface.
//!
//! Pure delegation to the x86 modules; the only logic is translating the
//! arch-neutral `map::` permission bits into x86 PTE flags. This is the seL4-style
//! "arch implementation" the generic core reaches through the trait.

use crate::arch::Arch;

pub struct X86_64;

impl Arch for X86_64 {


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
        crate::paging::map_page_alloc(space, vaddr, paddr, flags);
    }
    fn map_page_existing(space: u64, vaddr: u64, paddr: u64, perms: u64) -> bool {
        use crate::arch::interface::map;
        let mut flags = crate::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::paging::PTE_NX; }
        crate::paging::map_page(space, vaddr, paddr, flags)
    }
    fn init_vspace_root(base: u64) -> bool { crate::paging::init_vspace_root(base) }
    fn missing_leaf_bits(space: u64, vaddr: u64, size: u64) -> Option<u64> {
        crate::paging::missing_leaf_bits(space, vaddr, size)
    }
    fn table_parent_missing_bits(space: u64, level: u64, vaddr: u64) -> Option<u64> {
        crate::paging::table_parent_missing_bits(space, level, vaddr)
    }
    fn map_page_size(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64, size: u64) -> bool {
        use crate::arch::interface::map;
        let mut flags = crate::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::paging::PTE_NX; }
        // seL4 x86 vm_attributes: x86PWTBit=bit0, x86PCDBit=bit1, x86PATBit=bit2.
        if attrs & crate::abi::vm_attr::X86_PWT != 0 { flags |= crate::paging::PTE_PWT; }
        if attrs & crate::abi::vm_attr::X86_PCD != 0 { flags |= crate::paging::PTE_PCD; }
        if attrs & crate::abi::vm_attr::X86_PAT != 0 { flags |= crate::paging::PTE_PAT; }
        crate::paging::map_page_size(space, vaddr, paddr, flags, size)
    }
    fn map_device_page(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64) -> bool {
        use crate::arch::interface::map;
        if vaddr & 0xfff != 0 || paddr & 0xfff != 0 { return false; }
        // seL4 makeUserPTE: x86 user PTEs are executable when the cap has
        // read rights (XD = 0); VMKernelOnly (no read) sets XD.
        let exec = perms & map::READ != 0;
        crate::paging::map_mmio_user_attrs(space, vaddr, paddr,
            perms & map::WRITE != 0, exec, attrs)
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
    fn protect_va(space: u64, vaddr: u64, perms: u64, attrs: u64) -> bool {
        use crate::arch::interface::map;
        let mut flags = crate::paging::PTE_PRESENT;
        if perms & map::WRITE != 0 { flags |= crate::paging::PTE_WRITE; }
        if perms & map::USER != 0 { flags |= crate::paging::PTE_USER; }
        if perms & map::EXEC == 0 { flags |= crate::paging::PTE_NX; }
        if attrs & crate::abi::vm_attr::X86_PWT != 0 { flags |= crate::paging::PTE_PWT; }
        if attrs & crate::abi::vm_attr::X86_PCD != 0 { flags |= crate::paging::PTE_PCD; }
        if attrs & crate::abi::vm_attr::X86_PAT != 0 { flags |= crate::paging::PTE_PAT; }
        crate::paging::protect_va(space, vaddr, flags)
    }
    fn new_kernel_space() -> u64 {
        crate::paging::new_kernel_space()
    }
    fn read_space() -> u64 {
        // seL4 read_space(): the current VSpace root pointer (kernel pptr),
        // not the raw CR3 physical address.
        crate::arch::pa_to_va(crate::paging::read_cr3())
    }
    fn free_user_space(space: u64) {
        crate::paging::free_user_space(space);
    }
    fn pt_table_at(space: u64, level: u64, vaddr: u64) -> Option<u64> {
        crate::paging::pt_table_at(space, level, vaddr)
    }
    fn slot_present_at(space: u64, level: u64, vaddr: u64) -> bool {
        crate::paging::slot_present_at(space, level, vaddr)
    }
    fn attach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
        crate::paging::attach_table(space, level, vaddr, child_pa)
    }
    fn detach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
        crate::paging::detach_table(space, level, vaddr, child_pa)
    }

    fn tlb_flush_all() {
        // Reload CR3 (no PCID tag) to flush the non-global TLB for the current space.
        unsafe { crate::arch::x86_64::paging::load_cr3(crate::arch::pa_to_va(crate::arch::x86_64::paging::read_cr3() & !0xfff)); }
    }
    fn counter() -> u64 {
        let lo: u32; let hi: u32;
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
        ((hi as u64) << 32) | lo as u64
    }
    fn counter_hz() -> u64 { crate::cpu::tsc_hz() }
    fn set_deadline_ticks(counter_deadline: u64) { crate::arch::x86_64::smp::set_deadline_ticks(counter_deadline); }
}
