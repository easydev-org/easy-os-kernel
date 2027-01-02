//! riscv64 full-kernel entry + M-mode trap vector.
//! `_start` (M-mode, hart 0) sets up the stack, installs `mtvec`, then calls
//! `kmain_rv`. The trap vector saves the full GPR set + mepc/mstatus/mcause/mtval,
//! and dispatches:
//!   * machine-timer interrupt (mcause bit63 set, code 7)  -> irq_handler_rv
//!   * ecall from U-mode (mcause=8)                          -> syscall dispatch
//!   * anything else                                         -> fault/unexpected
//! Syscall ABI matches easyrt riscv64: a7=num, a0..a3=args, a0=result.

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    // Every hart (BSP + APs) enters here in M-mode when qemu boots with
    // -bios none. Hart 0 is the BSP; the rest set up a per-hart stack + mtvec
    // and wait for the BSP to release them (`ap_entry_rv`).
    csrr s1, mhartid
    bnez s1, ap_start_asm
    // sp = _stack_top; also keep it in mscratch so trap_vector can swap to a
    // kernel stack when a trap arrives from U-mode (riscv has no automatic
    // kernel-stack switch, unlike x86 TSS / aarch64 SP_EL1).
    la sp, _stack_top
    la t0, _exc_stack_top
    csrw mscratch, t0
    // mtvec = trap_vector (direct mode)
    la t0, trap_vector
    csrw mtvec, t0
    // PMP: with -bios none nothing configures PMP, and RISC-V denies U-mode access
    // to any physical memory unless a matching PMP entry allows it. Grant R/W/X to
    // the whole address space with NAPOT entry 0 (0x3fffffffffffffff = all memory),
    // cfg = R|W|X|A=NAPOT (0x0F... A=NAPOT is 0b11 => 0x1F). This is the usual
    // "no protection" brings up U-mode. Done before enabling translation.
    li t0, 0x3FFFFFFFFFFFFFFF
    csrw pmpaddr0, t0
    li t0, 0x1F
    csrw pmpcfg0, t0
    // Allow U-mode tasks to read the cycle/time counters (seL4-style user
    // rdtime for benchmarks: the mcbench root task times with rdtime).
    li t0, 7
    csrw mcounteren, t0
    csrw scounteren, t0
    // a1 holds the DTB physical address at boot (qemu).
    mv s0, a1
    call kmain_rv
park:
1:  wfi
    j 1b

    // AP hart entry (M-mode): per-hart stack from AP_STACKS[hart], own mtvec,
    // PMP open, then Rust per-core bring-up.
ap_start_asm:
    la sp, AP_STACKS
    li t0, 32768
    add sp, sp, t0
    mul t1, s1, t0
    add sp, sp, t1
    la t0, trap_vector
    csrw mtvec, t0
    li t0, 0x3FFFFFFFFFFFFFFF
    csrw pmpaddr0, t0
    li t0, 0x1F
    csrw pmpcfg0, t0
    li t0, 7
    csrw mcounteren, t0
    csrw scounteren, t0
    mv a0, s1
    call ap_entry_rv
2:  wfi
    j 2b

    .balign 4
trap_vector:
    // Preserve the interrupted t0 (x5) BEFORE using any register: stash it in
    // sscratch (unused by U-mode; M-mode has it). Using t0 before saving it
    // corrupted the user's t0 on every trap (timer preemption / syscall).
    csrw sscratch, t0
    // Swap to the per-CPU kernel stack ONLY for a U-mode trap (mstatus.MPP==0).
    // A trap taken in M-mode is already on this CPU's kernel stack (trap_vector
    // from idle); keep the current sp so the live kernel frame is preserved.
    csrr t0, mstatus
    srli t0, t0, 11
    andi t0, t0, 3
    bnez t0, 1f              // MPP != U (M-mode trap): keep current sp
    csrrw sp, mscratch, sp   // U trap: sp<-task kernel top, mscratch<-user sp
1:
    addi sp, sp, -288
    csrrw t0, sscratch, t0   // restore interrupted t0 into t0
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
    // regs[1] = interrupted sp. U trap: user sp is in mscratch; M trap: sp+288.
    csrr t0, mstatus
    srli t0, t0, 11
    andi t0, t0, 3
    bnez t0, 2f
    csrr t0, mscratch
    j 3f
2:
    addi t0, sp, 288
3:
    sd t0, 8(sp)
    // Leave mscratch holding the interrupted sp; the epilogue resets it to this
    // CPU's kernel stack top (set_kernel_sp / enter_user_frame_fpu).
    csrr t0, mepc
    sd t0, 248(sp)
    csrr t0, mstatus
    sd t0, 256(sp)
    csrr t0, mcause
    sd t0, 264(sp)
    csrr t0, mtval
    sd t0, 272(sp)

    mv a0, sp
    call trap_handler_rv
    mv sp, a0

    // Epilogue: restore mscratch per origin mode. U-origin -> this CPU's kernel
    // stack top (sp+288); M-origin -> leave mscratch unchanged.
    // Compute mscratch BEFORE restoring the GPRs: the old code used t0/t1 after
    // restoring x5/x6, clobbering the user's t0/t1 on every trap return (timer
    // preemption / syscall) and corrupting live user registers (miniz
    // decompress_fast -> wild-address store fault in fs_conc). Read the SAVED
    // mstatus from the frame (256(sp)).
    ld t1, 256(sp)
    srli t1, t1, 11
    andi t1, t1, 3
    bnez t1, 2f
    addi t1, sp, 288
    csrw mscratch, t1
2:
    ld t0, 248(sp)
    csrw mepc, t0
    ld t0, 256(sp)
    // Always enable U-mode FP (mstatus.FS = Dirty): the kernel switches the
    // full FP context per task, so FS is never lazily disabled.
    li t1, 0x6000
    or t0, t0, t1
    csrw mstatus, t0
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
    // Restore user sp last: ld sp, 8(sp) switches sp after reading the frame.
    ld sp, 8(sp)
    mret
"#);

extern "C" { static _stack_top: u8; }

/// Top of `core`'s static per-CPU kernel stack (BSP `_stack_top`, APs
/// `AP_STACKS[core]`). seL4 uses one kernel stack per CPU, not per TCB.
#[inline]
pub fn kernel_stack_top(core: usize) -> u64 {
    if core == 0 {
        (&raw const _stack_top) as u64
    } else {
        let c = core & 7;
        unsafe { (&raw const (*crate::arch::riscv64::smp::AP_STACKS.get())[c] as u64) + 32768 }
    }
}

/// Set mscratch to this CPU's kernel stack top (used by trap_vector to switch
/// from a U-mode stack to the per-CPU kernel stack).
#[inline]
pub fn set_kernel_sp(top: u64) {
    unsafe { core::arch::asm!("csrw mscratch, {}", in(reg) top, options(nomem, nostack)); }
}

/// TrapFrame layout MUST match the asm above. Slots: x1,x3..x31 in order,
/// then [30]=orig_sp, [31]=mepc, [32]=mstatus, [33]=mcause, [34]=mtval.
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
    #[inline] pub fn set_x(&mut self, n: usize, v: u64) { if n >= 1 && n <= 31 { self.regs[n - 1] = v; } }
}

fn trapwords_rv(f: &TrapFrame) -> [u64; crate::arch::TRAP_WORDS] {
    let mut w = [0u64; crate::arch::TRAP_WORDS];
    for i in 0..31 { w[i] = f.regs[i]; }
    w[31] = f.mepc;
    w[32] = f.mstatus;
    w
}
fn words_apply_rv(f: &mut TrapFrame, w: &[u64]) {
    for i in 0..31 { if i < w.len() { f.regs[i] = w[i]; } }
    if w.len() > 31 { f.mepc = w[31]; }
    if w.len() > 32 { f.mstatus = w[32]; }
}

const MCAUSE_MTI: u64 = 0x8000_0000_0000_0007;
const MCAUSE_MEI: u64 = 0x8000_0000_0000_000b;
const MCAUSE_ECALL_U: u64 = 8;
const MCAUSE_ECALL_M: u64 = 11;
const MCAUSE_STI: u64 = 0x8000_0000_0000_0005;

#[no_mangle]
pub extern "C" fn trap_handler_rv(f: &mut TrapFrame) -> *mut TrapFrame {
    crate::benchmark::entry_hook();
    let cause = f.mcause;
    if cause == crate::arch::riscv64::smp::MSI_CAUSE {
        // TLB shootdown IPI (CLINT MSIP): clear it and flush this hart's TLB.
        // Epoch begin/ack gives the initiator synchronous completion semantics.
        let ep = crate::sched::tlb_shootdown_begin();
        crate::arch::riscv64::smp::clear_ipi();
        crate::arch::riscv64::smp::tlb_shootdown_flush();
        crate::sched::tlb_shootdown_ack(ep);
        return f;
    }
    if cause == MCAUSE_MEI {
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
    if cause == MCAUSE_MTI || cause == MCAUSE_STI {
        // seL4 MCS IRQTimer: ackDeadlineIRQ (park the comparator) then charge
        // budget; schedule() reprograms via setNextInterrupt (one-shot).
        crate::arch::riscv64::timer::ack_deadline();
        crate::clock::tick();
        // seL4 IRQTimer: the timer line is kernel-owned (reserved, never issued
        // as an IRQHandler and never signalled to user space).
        let _ = crate::sched::sc_tick(crate::clock::now());
    let _ = crate::sched::domain_tick();
        // easyos extension P1-2: fire armed notification timers.
        let _ = crate::extension::timer_notify::fire_due(crate::clock::now());
        let from_user = (f.mstatus & (3 << 11)) == 0; // MPP == U(00)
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
    if cause == MCAUSE_ECALL_M {
        // ECALL from M-mode: only the SBI probe uses it (no firmware present
        // with `-bios none`). Record "not supported", advance mepc past the
        // ecall and return the sentinel result in a0.
        if crate::arch::riscv64::sbi::PROBE_ACTIVE.load(core::sync::atomic::Ordering::SeqCst) {
            crate::arch::riscv64::sbi::PROBE_ACTIVE.store(false, core::sync::atomic::Ordering::SeqCst);
            crate::arch::riscv64::sbi::PROBE_RESULT.store(u64::MAX, core::sync::atomic::Ordering::SeqCst);
            f.set_x(10, u64::MAX);
            f.mepc = f.mepc.wrapping_add(4);
            return f;
        }
        return f;
    }
    if cause == MCAUSE_ECALL_U {
        let tid = crate::sched::cur_tid();
        if tid == 0 { return f; }
        let w = trapwords_rv(f);
        crate::sched::save_current_user_context(&w);
        // ecall is 4 bytes; the trap saved mepc at the ecall itself. Advance
        // the saved context before the fastpath (which may switch away).
        crate::sched::task_mut(tid).regs[31] = crate::sched::task_ref(tid).regs[31].wrapping_add(4);
        // seL4 riscv fastpath: same-core Call/ReplyRecv bypasses the generic
        // invocation decoder.
        if crate::sched::valid_tid(tid) && crate::syscall::fastpath_try(tid) {
            crate::sched::finish_user_trap();
        }
        let scno = crate::regs::get(&w, crate::regs::SCNO_REG);
        crate::syscall::dispatch(tid, scno);
        crate::sched::finish_user_trap();
    }
    // seL4 c_traps.c: instruction/load/store access faults (1/5/7) and page
    // faults (12/13/15) plus the illegal-instruction case all go through
    // handleVMFaultEvent, same classification as crate::arch::classify_fault.
    let far = f.mtval;
    let is_user_fault = matches!(cause, 1 | 5 | 7 | 12 | 13 | 15 | 2);
    if is_user_fault && (f.mstatus & (3 << 11)) == 0 {
        let w = trapwords_rv(f);
        crate::sched::save_current_user_context(&w);
        crate::sched::deliver_user_fault(&w, cause, far, f.mepc, cause);
        crate::sched::finish_user_trap();
    }
    crate::serial::write_str("\n[mk-rv] unexpected trap mcause=");
    crate::serial::write_hex(cause);
    crate::serial::write_str(" mepc=");
    crate::serial::write_hex(f.mepc);
    crate::serial::write_str("\n");
    loop { unsafe { core::arch::asm!("wfi", options(nomem, nostack)); } }
}

/// Per-hart bring-up for an application hart (called from `ap_start_asm` in
/// M-mode): waits for the BSP's Sv39 root, loads the same satp, enables FP,
/// arms this hart's CLINT timer comparator, waits for `AP_GO`, then enters the
/// per-core scheduler loop. The hart id is used as the core index.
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
    // qemu -bios none gives a1=0; fall back to the loader-pinned DTB address.
    let dtb = if dtb_arg != 0 { dtb_arg } else { 0x8700_0000usize };
    crate::serial::init();
    crate::serial::write_str("\n[mk-rv] full microkernel core on riscv64\n");
    crate::serial::write_str("[mk-rv] dtb="); crate::serial::write_hex(dtb as u64); crate::serial::write_str("\n");
    // The DTB address must be known BEFORE pmm::init (it walks /memory to size RAM).
    crate::arch::riscv64::boot::set_dtb(dtb);
    crate::arch::riscv64::platform::set_dtb(dtb);
    crate::acpi::probe_topology(dtb as u64);
    // PMM MUST be initialised BEFORE mmu_on(): new_kernel_space() allocates the
    // kernel page tables via pmm::alloc_frame(), which before pmm::init() has an
    // empty bitmap and falls back to a fixed 0x8020_0000. pmm::init then treats
    // that address as free RAM and hands it out (boot untyped / user data),
    // overwriting the root page table with garbage (fs_conc: L2 entries became
    // random PPNs). With no satp loaded yet, M-mode runs on bare physical
    // addresses, so pmm init is safe before the MMU is on.
    crate::pmm::init(0);
    // Reserve the boot DTB page(s): qemu places the DTB inside RAM and the PMM
    // would otherwise hand those frames to the kernel pool / boot untyped.
    crate::pmm::reserve_range(dtb as u64, 0x100000);
    crate::serial::write_str("[mk-rv] pmm done\n");
    crate::pmm::init_kernel_pool(1024);
    if !crate::object::init_object_table() {
        crate::serial::write_str("[mk-rv] PANIC: object table region alloc failed\n");
    }
    crate::arch::riscv64::paging::mmu_on();
    crate::serial::write_str("[mk-rv] Sv39 MMU on\n");
    crate::pmm::report();
    // seL4 riscv platform_gen.h: KERNEL_TIMER_IRQ follows PLIC_MAX_IRQ=95 (and
    // the two IPIs in SMP builds): 96 in UP builds, 98 in SMP. Reserved at boot
    // (setIRQState(IRQTimer/IRQIPI)) so user space cannot issue handlers for it.
    {
        let timer_irq: u8 = if cfg!(easyos_up) { 96 } else { 98 };
        crate::object::irq_reserve_timer(timer_irq);
        if !cfg!(easyos_up) {
            crate::object::irq_reserve_timer(96); // IPI 0
            crate::object::irq_reserve_timer(97); // IPI 1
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
