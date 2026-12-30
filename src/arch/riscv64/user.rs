//! riscv64 user entry (U-mode) + VA layout. Mirrors the x86/aarch64 user.rs API.
//! Sv39 has a 39-bit VA (max 256 GiB), so the user base must sit below 2^38.
#![allow(dead_code)]
pub const USER_BASE: u64 = 0x20_0000_0000;               // 8 GiB
pub const USER_STACK_TOP: u64 = 0x20_0000_0000 + 0x2000_0000;
pub const SHARED_VA_BASE: u64 = 0x24_0000_0000;
pub const DEVICE_VA_BASE: u64 = 0x26_0000_0000;
pub const REGION_VA_BASE: u64 = 0x28_0000_0000;
pub const STARTUP_VA: u64 = 0x2C_0000_0000;
pub const SHARED_VA_STRIDE: u64 = 0x1000;

/// Enter U-mode with the full register frame from the TCB register context
/// (35 u64 words: regs[0..31] = x1..x31, mepc, mstatus, mcause, mtval).
pub unsafe fn enter_user_frame(space: u64, frame: *const u64) -> ! {
    crate::arch::riscv64::paging::load_cr3(space);
    // t4 (x29) is the frame base during the restore, then the base itself is
    // preserved in x5 (t0) while x29/x30/x31 are loaded (x5 restored last).
    let f = frame as usize;
    core::arch::asm!(
        "fence.i",
        "mv t4, {f}",
        "ld t3, 248(t4)", "csrw mepc, t3",
        "ld t3, 256(t4)", "li t5, 0x6000", "or t3, t3, t5", "csrw mstatus, t3",
        "ld x1, 0(t4)",
        "ld x2, 8(t4)",
        "ld x3, 16(t4)",
        "ld x4, 24(t4)",
        "ld x6, 40(t4)",
        "ld x7, 48(t4)",
        "ld x8, 56(t4)",
        "ld x9, 64(t4)",
        "ld x10, 72(t4)",
        "ld x11, 80(t4)",
        "ld x12, 88(t4)",
        "ld x13, 96(t4)",
        "ld x14, 104(t4)",
        "ld x15, 112(t4)",
        "ld x16, 120(t4)",
        "ld x17, 128(t4)",
        "ld x18, 136(t4)",
        "ld x19, 144(t4)",
        "ld x20, 152(t4)",
        "ld x21, 160(t4)",
        "ld x22, 168(t4)",
        "ld x23, 176(t4)",
        "ld x24, 184(t4)",
        "ld x25, 192(t4)",
        "ld x26, 200(t4)",
        "ld x27, 208(t4)",
        "ld x28, 216(t4)",
        "mv x5, t4",
        "ld x29, 224(x5)",
        "ld x30, 232(x5)",
        "ld x31, 240(x5)",
        "ld x5, 32(x5)",
        "mret",
        f = in(reg) f,
        options(noreturn),
    );
}

/// Enter U-mode restoring the full TCB register frame + FPU state, and set
/// mscratch to this CPU's static kernel stack top `ksp`. Never returns.
pub unsafe fn enter_user_frame_fpu(space: u64, frame: *const u64, fpu: *const u8, ksp: u64) -> ! {
    // The caller (return_to_user_core) has already loaded satp when the
    // address space changed; do not sfence.vma on every same-space return.
    let _ = space;
    core::arch::asm!(
        "fence.i",
        "csrw mscratch, {ksp}",
        "fld f0,   0(t3)",
        "fld f1,   8(t3)",
        "fld f2,  16(t3)",
        "fld f3,  24(t3)",
        "fld f4,  32(t3)",
        "fld f5,  40(t3)",
        "fld f6,  48(t3)",
        "fld f7,  56(t3)",
        "fld f8,  64(t3)",
        "fld f9,  72(t3)",
        "fld f10, 80(t3)",
        "fld f11, 88(t3)",
        "fld f12, 96(t3)",
        "fld f13,104(t3)",
        "fld f14,112(t3)",
        "fld f15,120(t3)",
        "fld f16,128(t3)",
        "fld f17,136(t3)",
        "fld f18,144(t3)",
        "fld f19,152(t3)",
        "fld f20,160(t3)",
        "fld f21,168(t3)",
        "fld f22,176(t3)",
        "fld f23,184(t3)",
        "fld f24,192(t3)",
        "fld f25,200(t3)",
        "fld f26,208(t3)",
        "fld f27,216(t3)",
        "fld f28,224(t3)",
        "fld f29,232(t3)",
        "fld f30,240(t3)",
        "fld f31,248(t3)",
        "ld t3, 256(t3)",
        "fscsr t3",
        "ld t3, 248(t4)", "csrw mepc, t3",
        "ld t3, 256(t4)", "li t5, 0x6000", "or t3, t3, t5", "csrw mstatus, t3",
        "ld x1, 0(t4)",
        "ld x2, 8(t4)",
        "ld x3, 16(t4)",
        "ld x4, 24(t4)",
        "ld x6, 40(t4)",
        "ld x7, 48(t4)",
        "ld x8, 56(t4)",
        "ld x9, 64(t4)",
        "ld x10, 72(t4)",
        "ld x11, 80(t4)",
        "ld x12, 88(t4)",
        "ld x13, 96(t4)",
        "ld x14, 104(t4)",
        "ld x15, 112(t4)",
        "ld x16, 120(t4)",
        "ld x17, 128(t4)",
        "ld x18, 136(t4)",
        "ld x19, 144(t4)",
        "ld x20, 152(t4)",
        "ld x21, 160(t4)",
        "ld x22, 168(t4)",
        "ld x23, 176(t4)",
        "ld x24, 184(t4)",
        "ld x25, 192(t4)",
        "ld x26, 200(t4)",
        "ld x27, 208(t4)",
        "ld x28, 216(t4)",
        "mv x5, t4",
        "ld x29, 224(x5)",
        "ld x30, 232(x5)",
        "ld x31, 240(x5)",
        "ld x5, 32(x5)",
        "mret",
        ksp = in(reg) ksp,
        in("t3") fpu,
        in("t4") frame as usize,
        options(noreturn),
    );
}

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
    ms |= 3u64 << 13;          // FS = Dirty (U-mode FP enabled)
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
    while o < stack_bytes { let _ = pg::map_user_ex(root, stack_lo + o, stack_phys + o, true, false); o += pg::PAGE; }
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
    crate::boot_task::record_root_image(phys, frames as u64, base, frames as u64);
    let _ = crate::elf::load_into(image, phys).ok()?;
    // Per-page permissions from PT_LOAD p_flags: W^X (code RX, data RW NX).
    let mut va = base & !(pg::PAGE - 1);
    let end_pg = (end + pg::PAGE - 1) & !(pg::PAGE - 1);
    while va < end_pg {
        let fl = crate::elf::flags_at(image, va);
        let _ = pg::map_user_ex(root, va, phys + (va - base), fl & 2 != 0, fl & 1 != 0);
        va += pg::PAGE;
    }
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes { let _ = pg::map_user_ex(root, stack_lo + o, stack_phys + o, true, false); o += pg::PAGE; }
    crate::clock::map_into(root);
    Some((root, entry))
}
