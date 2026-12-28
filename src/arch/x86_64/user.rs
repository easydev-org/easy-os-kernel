//! Ring-3 user task support: build an address space, map the ELF image, and the
//! low-level primitive to drop to CPL=3 on the *current* kernel stack.
#![allow(dead_code)]

use crate::paging::{self, PAGE, PTE_PRESENT, PTE_USER, PTE_WRITE};
use crate::pmm;

/// User images are linked at 512 GiB so they live under PML4[1], completely
/// outside the low-1-GiB kernel identity map (PML4[0], supervisor-only).
pub const USER_BASE: u64 = 0x80_0000_0000;

pub const USER_STACK_TOP: u64 = 0x80_0000_0000 + 0x2000_0000;

/// User virtual address where shared pages are mapped (below the clock page at
/// CLOCK_VA = 0x80_2000_0000). Each shared-page object maps at a slot here.
pub const SHARED_VA_BASE: u64 = 0x81_0000_0000;
/// User VA base for device MMIO windows (PML4[1], high addresses so every page
/// table level can be U/S=1 without exposing the kernel's low identity map).
pub const DEVICE_VA_BASE: u64 = 0x84_0000_0000;
/// User VA base for multi-page shared regions.
pub const REGION_VA_BASE: u64 = 0x85_0000_0000;
/// User VA where a parent maps a child's STARTUP CHANNEL page (argv/env/inherited
/// handles). A child reads its launch parameters from here; the parent fills a
/// shared page and MAP_INTOs it at this VA before the child runs. Fixed so a child
/// needs no argument from iretq (which carries none).
pub const STARTUP_VA: u64 = 0x86_0000_0000;
/// Spacing between shared-page slots (one 4 KiB page each, page apart).
pub const SHARED_VA_STRIDE: u64 = 0x1000;
const USER_STACK_PAGES: u64 = 32; // 128 KiB: compositors/servers need more than a page

extern "C" {
    /// Enter ring 3 at `entry` with user stack `stack_top`, using the current
    /// kernel stack (already set as TSS.rsp0 by the scheduler).
    pub fn enter_user_iretq(pml4: u64, entry: u64, stack_top: u64, start_arg: u64) -> !;
    /// Enter ring 3 with the FULL register frame from the TCB register context
    /// (22 u64 words, TrapFrame layout: r15..r15, ..., rip, cs, rflags, rsp, ss).
    pub fn enter_user_frame(pml4: u64, frame: *const u64) -> !;
    /// Enter ring 3 restoring the TCB register frame and FPU/vector state.
    /// rdi=pml4 (CR3 already loaded), rsi=frame, rdx=fpu area, rcx=per-CPU
    /// kernel stack top, r8=xsave-enabled flag.
    pub fn enter_user_frame_fpu(pml4: u64, frame: *const u64, fpu: *const u8,
                                kstack_top: u64, xsave: u64) -> !;
    /// Enter ring 3 restoring only the GPR/frame context; the hardware FPU
    /// state is owned lazily (seL4 lazyFPURestore) and restored on #NM.
    pub fn enter_user_frame_regs(pml4: u64, frame: *const u64, kstack_top: u64) -> !;
    /// Enter ring 3 via `sysretq` (seL4 restore_user_context fast path) when the
    /// frame came from a `syscall` entry (frame.error == -1). rdi=frame,
    /// rsi=per-CPU kernel stack top.
    pub fn enter_user_frame_sysret(frame: *const u64, kstack_top: u64) -> !;
    /// seL4 fastpath_restore: validate the TCB frame (syscall marker, TF clear,
    /// canonical RIP), update gs:[24] (currentThreadUserContext) and restore
    /// the frame with sysretq in one assembly block. rdi=frame, rsi=kstack_top,
    /// rdx=per-core gs:[24] slot address. If the frame cannot use sysretq it
    /// falls through to the generic iretq restore (`enter_user_frame_regs`).
    pub fn fastpath_restore_sysret(frame: *const u64, kstack_top: u64, gs_regs_slot: *mut u64) -> !;
}

/// 1 for a UP build (`--cfg easyos_up`): no swapgs on user return.
const EASYOS_UP: i32 = if cfg!(easyos_up) { 1 } else { 0 };

core::arch::global_asm!(
    r#"
    .section .text
    .global enter_user_iretq
enter_user_iretq:
    // rdi = pml4 (unused; CR3 is already loaded with its PCID tag by the
    // scheduler/caller), rsi = entry, rdx = stack_top, rcx = start_arg.
    // CR3 is already loaded (with its PCID tag) by the scheduler / caller before
    // this point. Writing it again here would flush the TLB and drop the PCID,
    // re-introducing the per-switch page-walk cost.
    push 0x1b          // user SS (UDATA|3)
    push rdx           // user RSP (must happen BEFORE rdx is overwritten)
    push 0x202         // RFLAGS (IF)
    push 0x23          // user CS (UCODE|3)
    push rsi           // user RIP
    // Guest entry arguments: SysV first arg in %rdi; Linux process entry ABI also
    // requires %rdx = rtld_fini (function pointer registered with atexit; must be
    // 0 for a statically linked program -- glibc _start copies %rdx to %r9 and
    // calls __libc_start_main, which registers it via __cxa_atexit; leaving the
    // old stack_top in %rdx made glibc call the stack on exit -> #PF issue #24).
    mov rdi, rcx
    mov rdx, rcx
.if {EASYOS_UP} == 0
    swapgs
.endif
    iretq

    .global enter_user_frame
enter_user_frame:
    // rdi = pml4 (unused; caller loaded CR3), rsi = *const u64 frame (22 words)
    // Build the iretq frame on the kernel stack from frame.rip/rflags/rsp.
    mov rax, [rsi + 20*8]   // user rsp
    push 0x1b               // user SS
    push rax
    mov rax, [rsi + 19*8]   // rflags
    push rax
    push 0x23               // user CS
    mov rax, [rsi + 17*8]   // rip
    push rax
    // Restore every GPR from the frame (rsi last: it is our base pointer).
    mov r15, [rsi + 0*8]
    mov r14, [rsi + 1*8]
    mov r13, [rsi + 2*8]
    mov r12, [rsi + 3*8]
    mov r11, [rsi + 4*8]
    mov r10, [rsi + 5*8]
    mov r9,  [rsi + 6*8]
    mov r8,  [rsi + 7*8]
    mov rbp, [rsi + 8*8]
    mov rdi, [rsi + 9*8]
    mov rdx, [rsi + 11*8]
    mov rcx, [rsi + 12*8]
    mov rbx, [rsi + 13*8]
    mov rax, [rsi + 14*8]
    mov rsi, [rsi + 10*8]
.if {EASYOS_UP} == 0
    swapgs
.endif
    iretq

    .global enter_user_frame_regs
enter_user_frame_regs:
    cli
    mov rsp, rdx            // reset to this CPU's static kernel stack top
    push 0x1b
    mov rax, [rsi + 20*8]
    push rax
    mov rax, [rsi + 19*8]
    push rax
    push 0x23
    mov rax, [rsi + 17*8]
    push rax
    mov r15, [rsi + 0*8]
    mov r14, [rsi + 1*8]
    mov r13, [rsi + 2*8]
    mov r12, [rsi + 3*8]
    mov r11, [rsi + 4*8]
    mov r10, [rsi + 5*8]
    mov r9,  [rsi + 6*8]
    mov r8,  [rsi + 7*8]
    mov rbp, [rsi + 8*8]
    mov rdi, [rsi + 9*8]
    mov rdx, [rsi + 11*8]
    mov rcx, [rsi + 12*8]
    mov rbx, [rsi + 13*8]
    mov rax, [rsi + 14*8]
    mov rsi, [rsi + 10*8]
.if {EASYOS_UP} == 0
    swapgs
.endif
    iretq

    .global enter_user_frame_sysret
enter_user_frame_sysret:
    // seL4 restore_user_context fast path: return with sysretq using the
    // TCB's saved RIP (rcx), RFLAGS (r11) and RSP. Only used when the frame
    // was entered via `syscall` (error == -1), RIP is canonical and TF is
    // clear, so the slow iretq path is avoided on every syscall round-trip.
    // No kernel-stack traffic: restore every GPR straight from the TCB frame
    // (rdi = frame pointer) and load user RSP last.
    cli
    mov r15, [rdi + 0*8]
    mov r14, [rdi + 1*8]
    mov r13, [rdi + 2*8]
    mov r12, [rdi + 3*8]
    // r11 = saved RFLAGS, rcx = saved RIP for sysretq
    mov r11, [rdi + 19*8]
    mov r10, [rdi + 5*8]
    mov r9,  [rdi + 6*8]
    mov r8,  [rdi + 7*8]
    mov rbp, [rdi + 8*8]
    mov rdx, [rdi + 11*8]
    mov rbx, [rdi + 13*8]
    mov rax, [rdi + 14*8]
    mov rcx, [rdi + 17*8]
    mov rsi, [rdi + 10*8]
    mov rsp, [rdi + 20*8]   // user RSP
    mov rdi, [rdi + 9*8]
.if {EASYOS_UP} == 0
    swapgs
.endif
    sysretq

    .global fastpath_restore_sysret
fastpath_restore_sysret:
    // rdi = frame, rsi = ksp, rdx = &gs:[24] (Intel syntax like the rest of
    // this file). seL4 fastpath_restore: validate the frame, publish
    // currentThreadUserContext and sysretq; fall back to iretq otherwise.
    mov [rdx], rdi
    cmp qword ptr [rdi + 16*8], -1    // error == -1 (syscall entry marker)
    jne 9f
    test qword ptr [rdi + 19*8], (1<<8)  // TF must be clear for sysretq
    jnz 9f
    mov rax, [rdi + 17*8]             // RIP must be canonical
    mov rcx, rax
    shl rcx, 16
    sar rcx, 16
    cmp rcx, rax
    jne 9f
    mov r15, [rdi + 0*8]
    mov r14, [rdi + 1*8]
    mov r13, [rdi + 2*8]
    mov r12, [rdi + 3*8]
    mov r11, [rdi + 19*8]
    mov r10, [rdi + 5*8]
    mov r9,  [rdi + 6*8]
    mov r8,  [rdi + 7*8]
    mov rbp, [rdi + 8*8]
    mov rdx, [rdi + 11*8]
    mov rbx, [rdi + 13*8]
    mov rax, [rdi + 14*8]
    mov rcx, [rdi + 17*8]
    mov rsi, [rdi + 10*8]
    mov rsp, [rdi + 20*8]
    mov rdi, [rdi + 9*8]
.if {EASYOS_UP} == 0
    swapgs
.endif
    sysretq
9:
    // Slow iretq restore: enter_user_frame_regs(rdi=pml4, rsi=frame, rdx=ksp).
    mov rdx, rsi
    mov rsi, rdi
    jmp enter_user_frame_regs

    .global enter_user_frame_fpu
enter_user_frame_fpu:
    cli
    mov rsp, rcx            // reset to this CPU's static kernel stack top
    mov r10, rdx            // fpu area
    test r8, r8
    jz 1f
    mov eax, -1
    mov edx, -1
    xrstor64 [r10]
    jmp 2f
1:
    fxrstor64 [r10]
2:
    // Build the iretq frame from the TCB register frame (rsi).
    push 0x1b
    mov rax, [rsi + 20*8]
    push rax
    mov rax, [rsi + 19*8]
    push rax
    push 0x23
    mov rax, [rsi + 17*8]
    push rax
    mov r15, [rsi + 0*8]
    mov r14, [rsi + 1*8]
    mov r13, [rsi + 2*8]
    mov r12, [rsi + 3*8]
    mov r11, [rsi + 4*8]
    mov r10, [rsi + 5*8]
    mov r9,  [rsi + 6*8]
    mov r8,  [rsi + 7*8]
    mov rbp, [rsi + 8*8]
    mov rdi, [rsi + 9*8]
    mov rdx, [rsi + 11*8]
    mov rcx, [rsi + 12*8]
    mov rbx, [rsi + 13*8]
    mov rax, [rsi + 14*8]
    mov rsi, [rsi + 10*8]
.if {EASYOS_UP} == 0
    swapgs
.endif
    iretq
"#,
    EASYOS_UP = const EASYOS_UP
);

/// Build a user address space containing `image` mapped at its link addresses,
/// plus a user stack. Returns (PML4 physical address, entry point).
/// Build an address space by copying caller-provided segments. Mechanism only:
/// the kernel copies each segment's file bytes to its vaddr (in a fresh physical
/// image) and zero-fills up to memsz; the caller (a user-space loader) supplies
/// vaddrs/sizes/entry. `stack_top` is the initial user stack pointer.
pub fn build_from_segments(segs: &[crate::sched::Seg], stack_top: u64) -> Option<u64> {
    // Find the vaddr span.
    let mut base = u64::MAX;
    let mut end = 0u64;
    for s in segs {
        if s.memsz < s.filesz {
            return None;
        }
        base = base.min(s.vaddr);
        end = end.max(s.vaddr + s.memsz);
    }
    if base == u64::MAX || end <= base || base < USER_BASE {
        return None;
    }
    let pml4 = paging::new_kernel_space();
    let span = end - base;
    let frames = ((span + PAGE - 1) / PAGE) as usize;
    let phys = pmm::alloc_contiguous(frames)?;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, frames * PAGE as usize) };
    for s in segs {
        let dst = (phys + (s.vaddr - base)) as *mut u8;
        if s.filesz > 0 {
            unsafe { core::ptr::copy_nonoverlapping(s.src as *const u8, dst, s.filesz as usize) };
        }
    }
    // Caller-supplied segments: executable image (RWX for compatibility with
    // user-space loaders that do not pass per-segment permissions); stack NX.
    paging::map_range(pml4, base, phys, span as u64, PTE_PRESENT | PTE_WRITE | PTE_USER);

    // Stack (non-executable).
    let stack_pages = USER_STACK_PAGES;
    let stack_phys = pmm::alloc_contiguous(stack_pages as usize)?;
    paging::map_range(
        pml4,
        stack_top - stack_pages * PAGE,
        stack_phys,
        stack_pages * PAGE,
        PTE_PRESENT | PTE_WRITE | PTE_USER | paging::PTE_NX,
    );
    Some(pml4)
}

pub fn build(image: &[u8]) -> Option<(u64, u64)> {
    let (base, end, entry, _segs) = crate::elf::layout(image).ok()?;
    if base < USER_BASE {
        return None;
    }
    let pml4 = paging::new_kernel_space();

    let span = end - base;
    let frames = ((span + PAGE - 1) / PAGE) as usize;
    let phys = pmm::alloc_contiguous(frames)?;
    crate::boot_task::record_root_image(phys, frames as u64, base, frames as u64);
    let _ = crate::elf::load_into(image, phys).ok()?;
    // Per-page permissions from PT_LOAD p_flags: W^X (code RX, data RW NX).
    let mut va = base & !(PAGE - 1);
    let end_pg = (end + PAGE - 1) & !(PAGE - 1);
    while va < end_pg {
        let fl = crate::elf::flags_at(image, va);
        let mut f = PTE_PRESENT | PTE_USER;
        if fl & 2 != 0 { f |= PTE_WRITE; }        // PF_W
        if fl & 1 == 0 { f |= paging::PTE_NX; }   // !PF_X
        paging::map_page_alloc(pml4, va, phys + (va - base), f);
        va += PAGE;
    }

    // Every task's address space gets the shared read-only clock page.
    crate::clock::map_into(pml4);

    // Device MMIO is NOT mapped into task address spaces by the kernel: a ring-3
    // driver obtains a Device capability and maps its own window via SYS_DEVICE_MAP
    // (see src/platform.rs + SYS_PLATFORM_DEVICE).

    let stack_frames = USER_STACK_PAGES as usize;
    let stack_phys = pmm::alloc_contiguous(stack_frames)?;
    paging::map_range(
        pml4,
        USER_STACK_TOP - USER_STACK_PAGES * PAGE,
        stack_phys,
        USER_STACK_PAGES * PAGE,
        PTE_PRESENT | PTE_WRITE | PTE_USER | paging::PTE_NX,
    );

    Some((pml4, entry))
}
