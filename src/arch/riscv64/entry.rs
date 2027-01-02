//! riscv64 full-kernel entry: M-mode boot shim + S-mode kernel + S-mode trap vector.
//!
//! The kernel runs in S-mode (seL4 riscv model). `_start` executes in M-mode
//! (QEMU `-bios none`): it opens PMP, delegates exceptions/interrupts to S-mode,
//! installs a minimal M-mode SBI handler (`set_timer`, `send_ipi`,
//! `get_spec_version`) that owns the CLINT, builds the seL4 high-half Sv39 root
//! (`PPTR_BASE` direct map + `KERNEL_ELF_BASE` image window) in `.boot`, installs
//! `satp`, and `mret`s to the high-half S-mode entry `s_entry`.
//!
//! The S-mode trap vector saves the GPR set + sepc/sstatus/scause/stval into the
//! TCB frame layout and dispatches:
//!   * supervisor timer interrupt (scause bit63, code 5) -> irq_handler_rv
//!   * supervisor software interrupt (code 1, IPI)       -> TLB shootdown
//!   * supervisor external interrupt (code 9, PLIC)      -> claim/complete
//!   * ecall from U-mode (cause 8)                        -> syscall dispatch
//!   * anything else                                      -> fault/unexpected
//! `sscratch` convention (Linux-style): 0 while in S-mode, kernel stack top
//! while in U-mode, so the trap vector detects a user trap with one swap.

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    // Every hart starts here in M-mode. BSP = hart 0.
    csrr s1, mhartid
    // PMP: QEMU virt has no firmware opening PMP; allow S/U access to all memory.
    li t0, 0x3FFFFFFFFFFFFFFF
    csrw pmpaddr0, t0
    li t0, 0x1F
    csrw pmpcfg0, t0
    // Delegation: all exceptions except ecall-from-S (bit 9, our SBI interface)
    // and ecall-from-M (bit 11); interrupts SSI/STI/SEI to S-mode.
    li t0, 0xf5ff
    csrw medeleg, t0
    li t0, 0x222
    csrw mideleg, t0
    li t0, 7
    csrw mcounteren, t0
    csrw scounteren, t0
    // Per-hart M-mode scratch (for the SBI/timer injection handler).
    la t0, __rv_m_scratch
    slli t1, s1, 6
    add t0, t0, t1
    csrw mscratch, t0
    la t0, m_trap_vector
    csrw mtvec, t0
    li t0, (1 << 7) | (1 << 3)      // M-mode MTIE + MSIE
    csrw mie, t0

    // ---- BSP: build the seL4 high-half Sv39 root in .boot.data ----
    bnez s1, 1f
    la t0, __rv_l2                  // L2 root (pptr = physical here, .boot is identity)
    la t1, __rv_l1_img              // shared 2 MiB image table (L2[258] & L2[510])
    la t2, __rv_l1_dev              // device table (L2[511], empty)
    // zero all three tables
    li t3, 0
    li t4, 512
0:  slli t5, t3, 3
    add t6, t0, t5
    sd zero, 0(t6)
    add t6, t1, t5
    sd zero, 0(t6)
    add t6, t2, t5
    sd zero, 0(t6)
    addi t3, t3, 1
    blt t3, t4, 0b
    // L1 image table: 512 x 2 MiB leaves mapping 0x80000000..0xC0000000
    // PTE = (pa>>2) | V|R|W|X|A|D|G (0xef)
    li t3, 0
    li t4, 0x80000000
    li t5, 0x200000
3:  srli a2, t4, 2
    ori a2, a2, 0xef
    slli a3, t3, 3
    add a3, t1, a3
    sd a2, 0(a3)
    add t4, t4, t5
    addi t3, t3, 1
    li a4, 512
    blt t3, a4, 3b
    // Direct map L2[256..510]: 1 GiB leaves; L2[258] and L2[510] alias L1 img.
    li t3, 256
    li a4, 0
    li t5, 0x40000000
4:  li a5, 258
    beq t3, a5, 5f
    li a5, 510
    beq t3, a5, 6f
    srli a2, a4, 2
    ori a2, a2, 0xef
    j 7f
5:  srli a2, t1, 2
    ori a2, a2, 0x1
    j 7f
6:  srli a2, t1, 2
    ori a2, a2, 0x1
7:  slli a3, t3, 3
    add a3, t0, a3
    sd a2, 0(a3)
    add a4, a4, t5
    addi t3, t3, 1
    li a5, 511
    blt t3, a5, 4b
    // L2[511] -> L1 dev (empty)
    li t3, 511
    srli a2, t2, 2
    ori a2, a2, 0x1
    slli a3, t3, 3
    add a3, t0, a3
    sd a2, 0(a3)
    // publish the root for the APs
    la t0, __rv_boot_root
    la t1, __rv_l2
    fence rw, rw
    sd t1, 0(t0)
    fence rw, rw
1:
    // Wait until the BSP published the root page table.
    la t0, __rv_boot_root
2:  ld t1, 0(t0)
    beqz t1, 2b
    fence rw, rw
    // satp = Sv39 (8<<60) | root>>12
    srli t2, t1, 12
    li t3, 8
    slli t3, t3, 60
    or t2, t2, t3
    csrw satp, t2
    sfence.vma
    // mret to the S-mode entry in the high half; a0 = hart, a1 = dtb pa.
    // (an absolute pointer: PC-relative from .boot to the high half is out of range)
    la t0, __rv_s_entry_ptr
    ld t0, 0(t0)
    csrw mepc, t0
    li t0, (1 << 11) | (1 << 7)     // MPP=S, MPIE=1
    csrw mstatus, t0
    mv a0, s1
    mret

    // ---- Minimal M-mode SBI + interrupt injection handler ----
    .balign 4
m_trap_vector:
    // t0 <- per-hart scratch pointer; mscratch <- interrupted t0
    csrrw t0, mscratch, t0
    sd t1, 0(t0)
    sd t2, 8(t0)
    sd t3, 16(t0)
    sd t4, 24(t0)
    sd t5, 32(t0)
    sd t6, 40(t0)
    csrr t1, mcause
    bltz t1, m_intr
    // Exception: only ecall from S (cause 9) is expected here (SBI call).
    li t2, 9
    bne t1, t2, m_unexp
    csrr t2, mepc
    addi t2, t2, 4
    csrw mepc, t2
    li t2, 0x54494D45               // SBI set_timer
    beq a7, t2, sbi_set_timer
    li t2, 0x73504950               // SBI send_ipi
    beq a7, t2, sbi_send_ipi
    li t2, 0x10                     // SBI get_spec_version
    beq a7, t2, sbi_get_spec
    li a0, -2                       // SBI_ERR_NOT_SUPPORTED
    j m_ret
sbi_get_spec:
    li a0, 0
    li a1, 0x02000000
    j m_ret
sbi_set_timer:
    // Clear STIP (bit 5) and program this hart's mtimecmp = a0.
    li t2, (1 << 5)
    csrc mip, t2
    csrr t3, mhartid
    li t4, 0x02004000
    slli t3, t3, 3
    add t4, t4, t3
    sd a0, 0(t4)
    li a0, 0
    j m_ret
sbi_send_ipi:
    // a0 = hart_mask, a1 = hart_mask_base; set CLINT MSIP for each target.
    li t3, 0x02000000
    li t4, 0
sbi_ipi_loop:
    beqz a0, sbi_ipi_done
    andi t5, a0, 1
    beqz t5, sbi_ipi_next
    add t5, t4, a1
    slli t6, t5, 2
    add t6, t3, t6
    li t5, 1
    sw t5, 0(t6)
sbi_ipi_next:
    srli a0, a0, 1
    addi t4, t4, 1
    li t6, 64
    blt t4, t6, sbi_ipi_loop
sbi_ipi_done:
    li a0, 0
    j m_ret
m_intr:
    andi t1, t1, 0xff
    li t2, 7                        // machine timer
    beq t1, t2, m_timer
    li t2, 3                        // machine software (IPI)
    beq t1, t2, m_soft
    j m_ret
m_timer:
    // Park this hart's comparator and inject STIP into S-mode.
    csrr t3, mhartid
    li t4, 0x02004000
    slli t3, t3, 3
    add t4, t4, t3
    li t5, -1
    sd t5, 0(t4)
    li t5, (1 << 5)
    csrs mip, t5
    j m_ret
m_soft:
    // Clear this hart's MSIP and inject SSIP into S-mode.
    csrr t3, mhartid
    li t4, 0x02000000
    slli t3, t3, 2
    add t4, t4, t3
    sw zero, 0(t4)
    li t5, (1 << 1)
    csrs mip, t5
    j m_ret
m_unexp:
    // Unexpected M-mode trap: skip the instruction to avoid a livelock.
    csrr t2, mepc
    addi t2, t2, 4
    csrw mepc, t2
m_ret:
    ld t1, 0(t0)
    ld t2, 8(t0)
    ld t3, 16(t0)
    ld t4, 24(t0)
    ld t5, 32(t0)
    ld t6, 40(t0)
    csrrw t0, mscratch, t0
    mret

    .section .boot.data, "aw"
    .balign 4096
__rv_l2: .space 4096
    .balign 4096
__rv_l1_img: .space 4096
    .balign 4096
__rv_l1_dev: .space 4096
    .balign 64
__rv_m_scratch: .space 8 * 64
    .balign 8
__rv_boot_root: .space 8
    .balign 8
__rv_s_entry_ptr: .dword s_entry

    // ---- S-mode entry + trap vector (high half, .text.vectors) ----
    .section .text.vectors, "ax"
    .balign 4
    .global s_entry
s_entry:
    // a0 = hart id, a1 = dtb physical address
    csrw sscratch, zero             // S-mode: sscratch is 0
    li t0, 0x6000                   // sstatus.FS = Dirty (FPU available in S-mode)
    csrs sstatus, t0
    la t0, trap_vector
    csrw stvec, t0
    bnez a0, s_ap_entry
    la sp, _stack_top
    mv a0, a1
    call kmain_rv
1:  wfi
    j 1b

s_ap_entry:
    // Per-hart kernel stack from the contiguous _kernel_stacks array.
    la sp, _kernel_stacks
    li t0, 65536
    add sp, sp, t0
    mul t1, a0, t0
    add sp, sp, t1
    call ap_entry_rv
2:  wfi
    j 2b

    .balign 4
trap_vector:
    // sscratch: 0 in S-mode / kernel stack top in U-mode.
    csrrw sp, sscratch, sp
    beqz sp, 2f
    // ---- from U-mode: sp = kernel stack top, sscratch = user sp ----
    addi sp, sp, -288
    sd x1,   0(sp)
    sd x3,  16(sp)
    sd x4,  24(sp)
    sd x5,  32(sp)
    sd x6,  40(sp)
    sd x7,  48(sp)
    sd x8,  56(sp)
    sd x9,  64(sp)
    sd x10, 72(sp)
    sd x11, 80(sp)
    sd x12, 88(sp)
    sd x13, 96(sp)
    sd x14,104(sp)
    sd x15,112(sp)
    sd x16,120(sp)
    sd x17,128(sp)
    sd x18,136(sp)
    sd x19,144(sp)
    sd x20,152(sp)
    sd x21,160(sp)
    sd x22,168(sp)
    sd x23,176(sp)
    sd x24,184(sp)
    sd x25,192(sp)
    sd x26,200(sp)
    sd x27,208(sp)
    sd x28,216(sp)
    sd x29,224(sp)
    sd x30,232(sp)
    sd x31,240(sp)
    csrr t0, sscratch
    sd t0, 8(sp)                    // regs[1] = user sp
    csrw sscratch, zero
    j 3f
2:  // ---- from S-mode: sscratch = original kernel sp, sp = 0 ----
    csrr sp, sscratch
    csrw sscratch, zero
    addi sp, sp, -288
    sd x1,   0(sp)
    sd x3,  16(sp)
    sd x4,  24(sp)
    sd x5,  32(sp)
    sd x6,  40(sp)
    sd x7,  48(sp)
    sd x8,  56(sp)
    sd x9,  64(sp)
    sd x10, 72(sp)
    sd x11, 80(sp)
    sd x12, 88(sp)
    sd x13, 96(sp)
    sd x14,104(sp)
    sd x15,112(sp)
    sd x16,120(sp)
    sd x17,128(sp)
    sd x18,136(sp)
    sd x19,144(sp)
    sd x20,152(sp)
    sd x21,160(sp)
    sd x22,168(sp)
    sd x23,176(sp)
    sd x24,184(sp)
    sd x25,192(sp)
    sd x26,200(sp)
    sd x27,208(sp)
    sd x28,216(sp)
    sd x29,224(sp)
    sd x30,232(sp)
    sd x31,240(sp)
    addi t0, sp, 288
    sd t0, 8(sp)                    // regs[1] = kernel sp
3:
    csrr t0, sepc
    sd t0, 248(sp)
    csrr t0, sstatus
    sd t0, 256(sp)
    csrr t0, scause
    sd t0, 264(sp)
    csrr t0, stval
    sd t0, 272(sp)

    mv a0, sp
    call trap_handler_rv
    mv sp, a0

    // Epilogue: decide return mode from saved sstatus.SPP (bit 8).
    ld t1, 256(sp)
    andi t2, t1, 0x100
    bnez t2, 4f
    addi t2, sp, 288
    csrw sscratch, t2               // returning to U: sscratch = kernel stack top
4:
    li t2, -0x103                   // clear SPP (bit 8) and SIE (bit 1)
    and t1, t1, t2
    li t2, 0x6020                   // SPIE=1, FS=Dirty
    or t1, t1, t2
    csrw sstatus, t1
    ld t0, 248(sp)
    csrw sepc, t0
    ld x1,   0(sp)
    ld x3,  16(sp)
    ld x4,  24(sp)
    ld x5,  32(sp)
    ld x6,  40(sp)
    ld x7,  48(sp)
    ld x8,  56(sp)
    ld x9,  64(sp)
    ld x10, 72(sp)
    ld x11, 80(sp)
    ld x12, 88(sp)
    ld x13, 96(sp)
    ld x14,104(sp)
    ld x15,112(sp)
    ld x16,120(sp)
    ld x17,128(sp)
    ld x18,136(sp)
    ld x19,144(sp)
    ld x20,152(sp)
    ld x21,160(sp)
    ld x22,168(sp)
    ld x23,176(sp)
    ld x24,184(sp)
    ld x25,192(sp)
    ld x26,200(sp)
    ld x27,208(sp)
    ld x28,216(sp)
    ld x29,224(sp)
    ld x30,232(sp)
    ld x31,240(sp)
    ld sp, 8(sp)
    sret
"#);

extern "C" {
    static _stack_top: u8;
    static _kernel_stacks: u8;
}

/// Top of `core`'s kernel stack (`_kernel_stacks` is a contiguous 64 KiB array).
#[inline]
pub fn kernel_stack_top(core: usize) -> u64 {
    let base = (&raw const _kernel_stacks) as u64;
    base + ((core & 7) as u64 + 1) * 0x10000
}

/// On riscv64 the kernel always runs in S-mode with `sscratch = 0`; the trap
/// vector switches to the per-CPU kernel stack via `enter_user_frame*`, which
/// sets `sscratch` to the stack top before `sret`.
#[inline]
pub fn set_kernel_sp(_top: u64) {
    unsafe { core::arch::asm!("csrw sscratch, zero", options(nomem, nostack)); }
}

/// TrapFrame layout MUST match the asm above. Slots: x1,x3..x31 in order,
/// then [30]=orig_sp, [31]=sepc, [32]=sstatus, [33]=scause, [34]=stval.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    /// regs[i] = register x(i+1): regs[0]=x1(ra) .. regs[30]=x31. regs[1] is the
    /// saved original sp (x2) so the frame is a full 31-GPR snapshot.
    pub regs: [u64; 31],
    pub mepc: u64,
    pub mstatus: u64,
    pub mcause: u64,
    pub mtval: u64,
}
impl TrapFrame {
    #[allow(dead_code)]
    #[inline] pub fn x(&self, n: usize) -> u64 { if n >= 1 && n <= 31 { self.regs[n - 1] } else { 0 } }
    #[allow(dead_code)]
    #[inline] pub fn set_x(&mut self, n: usize, v: u64) { if n >= 1 && n <= 31 { self.regs[n - 1] = v; } }
}

fn trapwords_rv(f: &TrapFrame) -> [u64; crate::arch::TRAP_WORDS] {
    let mut w = [0u64; crate::arch::TRAP_WORDS];
    for i in 0..31 { w[i] = f.regs[i]; }
    w[31] = f.mepc;
    w[32] = f.mstatus;
    w
}
#[allow(dead_code)]
fn words_apply_rv(f: &mut TrapFrame, w: &[u64]) {
    for i in 0..31 { if i < w.len() { f.regs[i] = w[i]; } }
    if w.len() > 31 { f.mepc = w[31]; }
    if w.len() > 32 { f.mstatus = w[32]; }
}

const SCAUSE_STI: u64 = 0x8000_0000_0000_0005;
const SCAUSE_SEI: u64 = 0x8000_0000_0000_0009;
const SCAUSE_ECALL_U: u64 = 8;
const SSTATUS_SPP: u64 = 1 << 8;

#[no_mangle]
pub extern "C" fn trap_handler_rv(f: &mut TrapFrame) -> *mut TrapFrame {
    crate::benchmark::entry_hook();
    let cause = f.mcause;
    let from_user = (f.mstatus & SSTATUS_SPP) == 0;
    if cause == crate::arch::riscv64::smp::MSI_CAUSE {
        // Supervisor software interrupt (IPI): clear it and flush this hart's TLB.
        let ep = crate::sched::tlb_shootdown_begin();
        crate::arch::riscv64::smp::clear_ipi();
        crate::arch::riscv64::smp::tlb_shootdown_flush();
        crate::sched::tlb_shootdown_ack(ep);
        return f;
    }
    if cause == SCAUSE_SEI {
        // PLIC external device interrupt: claim the source, signal the bound
        // Notification, complete the source.
        let src = crate::arch::riscv64::plic::claim();
        if src != 0 {
            if let Some(nid) = crate::object::notification_for_irq((src & 0xff) as u8) {
                crate::object::notify(nid);
            }
            crate::arch::riscv64::plic::complete(src);
        }
        return f;
    }
    if cause == SCAUSE_STI {
        crate::arch::riscv64::timer::ack_deadline();
        crate::clock::tick();
        let _ = crate::sched::sc_tick(crate::clock::now());
        let _ = crate::sched::domain_tick();
        let _ = crate::extension::timer_notify::fire_due(crate::clock::now());
        if from_user {
            let w = trapwords_rv(f);
            crate::sched::save_current_user_context(&w);
        }
        let _ = crate::sched::service_stall_request(from_user);
        crate::sched::preempt(from_user);
        if from_user { crate::sched::finish_user_trap(); }
        crate::sched::mcs::set_next_interrupt();
        return f;
    }
    if cause == SCAUSE_ECALL_U {
        let tid = crate::sched::cur_tid();
        if tid == 0 { return f; }
        let w = trapwords_rv(f);
        crate::sched::save_current_user_context(&w);
        // ecall is 4 bytes; the trap saved sepc at the ecall itself.
        crate::sched::task_mut(tid).regs[31] = crate::sched::task_ref(tid).regs[31].wrapping_add(4);
        if crate::sched::valid_tid(tid) && crate::syscall::fastpath_try(tid) {
            crate::sched::finish_user_trap();
        }
        let scno = crate::regs::get(&w, crate::regs::SCNO_REG);
        crate::syscall::dispatch(tid, scno);
        crate::sched::finish_user_trap();
    }
    let far = f.mtval;
    let is_user_fault = matches!(cause, 1 | 5 | 7 | 12 | 13 | 15 | 2);
    if is_user_fault && from_user {
        let w = trapwords_rv(f);
        crate::sched::save_current_user_context(&w);
        crate::sched::deliver_user_fault(&w, cause, far, f.mepc, cause);
        crate::sched::finish_user_trap();
    }
    crate::serial::write_str("\n[mk-rv] unexpected trap scause=");
    crate::serial::write_hex(cause);
    crate::serial::write_str(" sepc=");
    crate::serial::write_hex(f.mepc);
    crate::serial::write_str(" stval=");
    crate::serial::write_hex(far);
    crate::serial::write_str("\n");
    loop { unsafe { core::arch::asm!("wfi", options(nomem, nostack)); } }
}

/// Per-hart bring-up for an application hart (entered from `s_ap_entry` in
/// S-mode with satp already loaded from the boot root): loads the shared Sv39
/// root, enables FP, arms this hart's timer (SBI), waits for `AP_GO`, then
/// enters the per-core scheduler loop.
#[no_mangle]
pub extern "C" fn ap_entry_rv(hart: u64) -> ! {
    use core::sync::atomic::Ordering;
    let c = (hart as usize) & 7;
    loop {
        if crate::arch::riscv64::paging::KERNEL_ROOT.load(Ordering::SeqCst) != 0 { break; }
        unsafe { core::arch::asm!("pause", options(nomem, nostack)); }
    }
    unsafe {
        crate::arch::riscv64::paging::load_cr3(crate::arch::riscv64::paging::KERNEL_ROOT.load(Ordering::SeqCst));
    }
    crate::arch::riscv64::cpu::enable_fpu();
    crate::arch::riscv64::timer::init_cpu();
    crate::arch::riscv64::smp::init_ipi();
    while !crate::smp::AP_GO.load(Ordering::SeqCst) {
        unsafe { core::arch::asm!("pause", options(nomem, nostack)); }
    }
    crate::arch::riscv64::smp::AP_ONLINE.fetch_add(1, Ordering::SeqCst);
    crate::sched::ap_scheduler_loop(c);
}

#[no_mangle]
pub extern "C" fn kmain_rv(dtb_arg: usize) -> ! {
    // QEMU passes its own DTB address in a1 (0x9fe0_0000 on virt); the harness
    // (ktest / coreland) pins a patched DTB (with /chosen initrd) at 0x8700_0000.
    // Prefer the pinned DTB when it holds the FDT magic, else the a1 pointer.
    let pinned = 0x8700_0000usize;
    let pinned_magic = unsafe { u32::from_be(core::ptr::read_volatile(crate::arch::riscv64::paging::pa_to_va(pinned as u64) as *const u32)) };
    let dtb = if pinned_magic == 0xd00d_feed { pinned } else if dtb_arg != 0 { dtb_arg } else { pinned };
    crate::serial::init();
    crate::serial::write_str("\n[mk-rv] full microkernel core on riscv64 (S-mode, seL4 high-half)\n");
    crate::serial::write_str("[mk-rv] dtb="); crate::serial::write_hex(dtb as u64); crate::serial::write_str("\n");
    crate::arch::riscv64::boot::set_dtb(dtb);
    crate::arch::riscv64::platform::set_dtb(dtb);
    crate::acpi::probe_topology(dtb as u64);
    // satp already holds the seL4 high-half root installed by the M-mode shim.
    crate::arch::riscv64::paging::mmu_on();
    crate::serial::write_str("[mk-rv] Sv39 high-half MMU on\n");
    crate::pmm::init(0);
    crate::pmm::reserve_range(dtb as u64, 0x100000);
    crate::serial::write_str("[mk-rv] pmm done\n");
    crate::pmm::init_kernel_pool(1024);
    if !crate::object::init_object_table() {
        crate::serial::write_str("[mk-rv] PANIC: object table region alloc failed\n");
    }
    crate::pmm::report();
    {
        let timer_irq: u8 = if cfg!(easyos_up) { 96 } else { 98 };
        crate::object::irq_reserve_timer(timer_irq);
        if !cfg!(easyos_up) {
            crate::object::irq_reserve_timer(96);
            crate::object::irq_reserve_timer(97);
        }
    }
    crate::clock::init(100);
    crate::object::init_boot_untyped(65536);
    crate::platform::scan_virtio();
    crate::serial::write_str("[mk-rv] virtio slots=");
    crate::serial::write_u32(crate::platform::slot_count() as u32);
    crate::serial::write_str(" heap=");
    crate::serial::write_str(if crate::heap::selftest() { "PASS" } else { "FAIL" });
    crate::serial::write_str("\nRUST-MK-RV-OK\n");
    crate::arch::riscv64::timer::bring_up();
    crate::arch::riscv64::smp::AP_GO.store(true, core::sync::atomic::Ordering::SeqCst);
    match crate::boot::module(0, 0) {
        Some((pa, sz)) => {
            crate::serial::write_str("[mk-rv] booting root task from initrd\n");
            if !crate::boot_task::load_and_run(pa, sz) {
                crate::serial::write_str("[mk-rv] boot_task: no loadable root task\n");
            }
            loop { crate::arch::idle_halt(); }
        }
        None => {
            crate::serial::write_str("[mk-rv] no initrd\n");
            loop { crate::arch::idle_halt(); }
        }
    }
}
