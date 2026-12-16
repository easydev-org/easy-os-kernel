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

const USER_STACK_PAGES: u64 = 512; // 2 MiB: netstack/smoltcp + compositors need a deep stack (128 KiB overflowed smoltcp state on arm)

pub fn build_from_segments(segs: &[crate::sched::Seg], _stack_top: u64) -> Option<u64> {
    use crate::arch::aarch64::paging as pg;
    // Determine the vaddr span.
    let mut base = u64::MAX;
    let mut end = 0u64;
    for s in segs {
        if s.memsz < s.filesz { return None; }
        base = base.min(s.vaddr);
        end = end.max(s.vaddr + s.memsz);
    }
    if base == u64::MAX || end <= base || base < USER_BASE { return None; }
    let root = pg::new_kernel_space();
    let span = end - base;
    let frames = ((span + pg::PAGE - 1) / pg::PAGE) as usize;
    let phys = crate::pmm::alloc_contiguous(frames)?;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, frames * pg::PAGE as usize) };
    for s in segs {
        let dst = (phys + (s.vaddr - base)) as *mut u8;
        if s.filesz > 0 {
            unsafe { core::ptr::copy_nonoverlapping(s.src as *const u8, dst, s.filesz as usize) };
        }
    }
    // Map every page of [base, base+span) user-RWX.
    let mut off = 0u64;
    while off < span {
        let _ = pg::map_user_low(root, base + off, phys + off);
        off += pg::PAGE;
    }
    // User stack.
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes {
        let _ = pg::map_user_low(root, stack_lo + o, stack_phys + o);
        o += pg::PAGE;
    }
    // Shared read-only clock page into every task (matches x86's user::build).
    crate::clock::map_into(root);
    Some(root)
}

pub fn build(image: &[u8]) -> Option<(u64, u64)> {
    use crate::arch::aarch64::paging as pg;
    let (base, end, entry, _n) = crate::elf::layout(image).ok()?;
    if base < USER_BASE { return None; }
    let root = pg::new_kernel_space();
    let span = end - base;
    let frames = ((span + pg::PAGE - 1) / pg::PAGE) as usize;
    let phys = crate::pmm::alloc_contiguous(frames)?;
    let _ = crate::elf::load_into(image, phys).ok()?;
    let mut off = 0u64;
    while off < span {
        let _ = pg::map_user_low(root, base + off, phys + off);
        off += pg::PAGE;
    }
    // User stack.
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes {
        let _ = pg::map_user_low(root, stack_lo + o, stack_phys + o);
        o += pg::PAGE;
    }
    // Shared read-only clock page (see build_from_segments).
    crate::clock::map_into(root);
    Some((root, entry))
}
