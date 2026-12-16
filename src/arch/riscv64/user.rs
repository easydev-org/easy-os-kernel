//! riscv64 user entry (U-mode) + VA layout. Mirrors the x86/aarch64 user.rs API.
//! Sv39 has a 39-bit VA (max 256 GiB), so the user base must sit below 2^38.
pub const USER_BASE: u64 = 0x20_0000_0000;               // 8 GiB
pub const USER_STACK_TOP: u64 = 0x20_0000_0000 + 0x2000_0000;
pub const SHARED_VA_BASE: u64 = 0x24_0000_0000;
pub const DEVICE_VA_BASE: u64 = 0x26_0000_0000;
pub const REGION_VA_BASE: u64 = 0x28_0000_0000;
pub const STARTUP_VA: u64 = 0x2C_0000_0000;
pub const SHARED_VA_STRIDE: u64 = 0x1000;

/// Enter U-mode at `entry` (a0=arg) in `space`, stack `user_rsp`. Never returns.
pub unsafe fn enter_user_iretq(space: u64, entry: u64, user_rsp: u64, arg: u64) -> ! {
    crate::arch::riscv64::paging::load_cr3(space);
    // mstatus setup in Rust (clear MIE, set MPIE, clear MPP -> U), then a minimal
    // asm that only writes mepc/satp/sp/a0 and mret. Clobbering is declared so the
    // compiler does not place any input operand in a register the asm overwrites
    // (a previous version used t0..t4 undeclared, corrupting the mepc operand).
    let mut ms: u64;
    core::arch::asm!("csrr {}, mstatus", out(reg) ms);
    ms &= !(1u64 << 3);        // MIE = 0
    ms |= 1u64 << 7;           // MPIE = 1
    ms &= !(3u64 << 11);       // MPP = 0 (U)
    let satp: u64;
    core::arch::asm!("csrr {}, satp", out(reg) satp);
    core::arch::asm!(
        "csrw mstatus, {ms}",
        "csrw mepc, {e}",
        "csrw satp, {s}",
        "sfence.vma",
        "fence.i",              // I-cache coherence: user code was just written by stores
        "mv sp, {sp}",
        "mv a0, {arg}",
        "mret",
        ms = in(reg) ms,
        e = in(reg) entry,
        s = in(reg) satp,
        sp = in(reg) user_rsp,
        arg = in(reg) arg,
        options(noreturn),
    );
}

const USER_STACK_PAGES: u64 = 512; // 2 MiB deep stack

pub fn build_from_segments(segs: &[crate::sched::Seg], _stack_top: u64) -> Option<u64> {
    use crate::arch::riscv64::paging as pg;
    let mut base = u64::MAX; let mut end = 0u64;
    for s in segs {
        if s.memsz < s.filesz { return None; }
        base = base.min(s.vaddr); end = end.max(s.vaddr + s.memsz);
    }
    if base == u64::MAX || end <= base || base < USER_BASE { return None; }
    let root = pg::new_kernel_space();
    let span = end - base;
    let frames = ((span + pg::PAGE - 1) / pg::PAGE) as usize;
    let phys = crate::pmm::alloc_contiguous(frames)?;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, frames * pg::PAGE as usize) };
    for s in segs {
        let dst = (phys + (s.vaddr - base)) as *mut u8;
        if s.filesz > 0 { unsafe { core::ptr::copy_nonoverlapping(s.src as *const u8, dst, s.filesz as usize) }; }
    }
    let mut off = 0u64;
    while off < span { let _ = pg::map_user_low(root, base + off, phys + off); off += pg::PAGE; }
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes { let _ = pg::map_user_low(root, stack_lo + o, stack_phys + o); o += pg::PAGE; }
    crate::clock::map_into(root);
    Some(root)
}

pub fn build(image: &[u8]) -> Option<(u64, u64)> {
    use crate::arch::riscv64::paging as pg;
    let (base, end, entry, _n) = crate::elf::layout(image).ok()?;
    if base < USER_BASE { return None; }
    let root = pg::new_kernel_space();
    let span = end - base;
    let frames = ((span + pg::PAGE - 1) / pg::PAGE) as usize;
    let phys = crate::pmm::alloc_contiguous(frames)?;
    let _ = crate::elf::load_into(image, phys).ok()?;
    let mut off = 0u64;
    while off < span { let _ = pg::map_user_low(root, base + off, phys + off); off += pg::PAGE; }
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes { let _ = pg::map_user_low(root, stack_lo + o, stack_phys + o); o += pg::PAGE; }
    crate::clock::map_into(root);
    Some((root, entry))
}
