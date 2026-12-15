//! aarch64 user entry (EL0) + VA layout. Mirrors the x86 user.rs API the core uses.

pub const USER_BASE: u64 = 0x80_0000_0000;
pub const USER_STACK_TOP: u64 = 0x80_0000_0000 + 0x2000_0000;
pub const SHARED_VA_BASE: u64 = 0x81_0000_0000;
pub const DEVICE_VA_BASE: u64 = 0x84_0000_0000;
pub const REGION_VA_BASE: u64 = 0x85_0000_0000;
pub const STARTUP_VA: u64 = 0x86_0000_0000;
pub const SHARED_VA_STRIDE: u64 = 0x1000;

/// Enter EL0 at `entry` with user stack `user_rsp`, in address space `space`,
/// passing `arg` in x0. Never returns (control comes back via the EL0 vector).
pub unsafe fn enter_user_iretq(space: u64, entry: u64, user_rsp: u64, arg: u64) -> ! {
    crate::arch::aarch64::paging::load_cr3(space);
    core::arch::asm!(
        "msr elr_el1, {e}",
        "msr spsr_el1, {s}",   // EL0t, interrupts enabled
        "msr sp_el0, {sp}",
        "msr daifclr, #0xf",
        "eret",
        e = in(reg) entry,
        s = in(reg) 0u64,      // M=0 => EL0t, DAIF=0
        sp = in(reg) user_rsp,
        in("x0") arg,
        options(noreturn),
    );
}

pub fn build_from_segments(segs: &[crate::sched::Seg], stack_top: u64) -> Option<u64> {
    let root = crate::arch::aarch64::paging::new_kernel_space();
    let _ = stack_top;
    for s in segs {
        let mut off = 0u64;
        while off < s.memsz {
            let va = s.vaddr + off;
            let pa = crate::arch::aarch64::paging::alloc_frame_zeroed()?;
            crate::arch::aarch64::paging::map_page(root, va, pa,
                crate::arch::aarch64::paging::PTE_PRESENT | crate::arch::aarch64::paging::PTE_WRITE | crate::arch::aarch64::paging::PTE_USER);
            off += 0x1000;
        }
    }
    Some(root)
}
pub fn build(_image: &[u8]) -> Option<(u64, u64)> { None }
