//! aarch64 user entry (EL0) + VA layout. Mirrors the x86 user.rs API the core uses.
#![allow(dead_code)]

pub const USER_BASE: u64 = 0x80_0000_0000;
pub const USER_STACK_TOP: u64 = 0x80_0000_0000 + 0x2000_0000;
pub const SHARED_VA_BASE: u64 = 0x81_0000_0000;
pub const DEVICE_VA_BASE: u64 = 0x84_0000_0000;
pub const REGION_VA_BASE: u64 = 0x85_0000_0000;
pub const STARTUP_VA: u64 = 0x86_0000_0000;
pub const SHARED_VA_STRIDE: u64 = 0x1000;

/// Enter EL0 with the full register frame from the TCB register context
/// (36 u64 words: x0..x30, elr, spsr, sp_el0, sp, pad).
pub unsafe fn enter_user_frame(space: u64, frame: *const u64) -> ! {
    crate::arch::aarch64::paging::load_cr3(space);
    // Pin the frame pointer in x16 for the whole sequence: x16 is restored LAST
    // from the frame; x17 is the scratch for elr/spsr/sp_el0 and is restored as
    // well. (A compiler-chosen base register could be clobbered mid-sequence.)
    let f = frame as usize;
    core::arch::asm!(
        "mov x16, {f}",
        "ldr x17, [x16, #31*8]", "msr elr_el1, x17",
        "ldr x17, [x16, #32*8]", "msr spsr_el1, x17",
        "ldr x17, [x16, #33*8]", "msr sp_el0, x17",
        "ldp x0, x1, [x16, #0*8]",
        "ldp x2, x3, [x16, #2*8]",
        "ldp x4, x5, [x16, #4*8]",
        "ldp x6, x7, [x16, #6*8]",
        "ldp x8, x9, [x16, #8*8]",
        "ldp x10, x11, [x16, #10*8]",
        "ldp x12, x13, [x16, #12*8]",
        "ldp x14, x15, [x16, #14*8]",
        "ldr x17, [x16, #17*8]",
        "ldp x18, x19, [x16, #18*8]",
        "ldp x20, x21, [x16, #20*8]",
        "ldp x22, x23, [x16, #22*8]",
        "ldp x24, x25, [x16, #24*8]",
        "ldp x26, x27, [x16, #26*8]",
        "ldr x28, [x16, #28*8]",
        "ldr x29, [x16, #29*8]",
        "ldr x30, [x16, #30*8]",
        "ldr x16, [x16, #16*8]",
        "eret",
        f = in(reg) f,
        options(noreturn),
    );
}

/// Enter EL0 restoring the full TCB register frame + FPU/SIMD state on this
/// CPU's static kernel stack top `ksp`. Never returns.
pub unsafe fn enter_user_frame_fpu(space: u64, frame: *const u64, fpu: *const u8, ksp: u64) -> ! {
    // The caller (return_to_user_core) has already loaded TTBR0 when the
    // address space changed; do not rewrite it (and flush the TLB) on every
    // same-VSpace syscall return.
    let _ = space;
    core::arch::asm!(
        "mov sp, {ksp}",
        // x9 = fpu area, x16 = TCB register frame (explicit reg inputs).
        // Restore FP/SIMD state from fpu (q0..q31, fpsr, fpcr).
        "ldp q0,  q1,  [x9, #0]",
        "ldp q2,  q3,  [x9, #32]",
        "ldp q4,  q5,  [x9, #64]",
        "ldp q6,  q7,  [x9, #96]",
        "ldp q8,  q9,  [x9, #128]",
        "ldp q10, q11, [x9, #160]",
        "ldp q12, q13, [x9, #192]",
        "ldp q14, q15, [x9, #224]",
        "ldp q16, q17, [x9, #256]",
        "ldp q18, q19, [x9, #288]",
        "ldp q20, q21, [x9, #320]",
        "ldp q22, q23, [x9, #352]",
        "ldp q24, q25, [x9, #384]",
        "ldp q26, q27, [x9, #416]",
        "ldp q28, q29, [x9, #448]",
        "ldp q30, q31, [x9, #480]",
        "ldr x10, [x9, #512]",
        "msr fpsr, x10",
        "ldr x10, [x9, #520]",
        "msr fpcr, x10",
        // Restore the TCB register frame (x16 base; x16 restored last).
        "ldr x17, [x16, #31*8]", "msr elr_el1, x17",
        "ldr x17, [x16, #32*8]", "msr spsr_el1, x17",
        "ldr x17, [x16, #33*8]", "msr sp_el0, x17",
        "ldp x0, x1, [x16, #0*8]",
        "ldp x2, x3, [x16, #2*8]",
        "ldp x4, x5, [x16, #4*8]",
        "ldp x6, x7, [x16, #6*8]",
        "ldp x8, x9, [x16, #8*8]",
        "ldp x10, x11, [x16, #10*8]",
        "ldp x12, x13, [x16, #12*8]",
        "ldp x14, x15, [x16, #14*8]",
        "ldr x17, [x16, #17*8]",
        "ldp x18, x19, [x16, #18*8]",
        "ldp x20, x21, [x16, #20*8]",
        "ldp x22, x23, [x16, #22*8]",
        "ldp x24, x25, [x16, #24*8]",
        "ldp x26, x27, [x16, #26*8]",
        "ldr x28, [x16, #28*8]",
        "ldr x29, [x16, #29*8]",
        "ldr x30, [x16, #30*8]",
        "ldr x16, [x16, #16*8]",
        "eret",
        ksp = in(reg) ksp,
        in("x9") fpu,
        in("x16") frame as usize,
        options(noreturn),
    );
}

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
    // Map every page of [base, base+span) user-RWX (caller-supplied segments).
    let mut off = 0u64;
    while off < span {
        let _ = pg::map_user_low(root, base + off, phys + off);
        off += pg::PAGE;
    }
    // User stack (non-executable).
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes {
        let _ = pg::map_user_ex(root, stack_lo + o, stack_phys + o, true, false);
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
    // User stack (non-executable).
    let stack_bytes = USER_STACK_PAGES * pg::PAGE;
    let stack_phys = crate::pmm::alloc_contiguous(USER_STACK_PAGES as usize)?;
    let stack_lo = USER_STACK_TOP - stack_bytes;
    let mut o = 0u64;
    while o < stack_bytes {
        let _ = pg::map_user_ex(root, stack_lo + o, stack_phys + o, true, false);
        o += pg::PAGE;
    }
    // Shared read-only clock page (see build_from_segments).
    crate::clock::map_into(root);
    Some((root, entry))
}
