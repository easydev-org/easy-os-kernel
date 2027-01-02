//! aarch64 full-kernel entry + EL0 exception vectors.
//!
//! `_start` runs in EL3 (qemu virt,secure=on): drop to secure EL1, enable FP/SIMD +
//! MMU (identity), install the vector table, then call `kmain_arm`. The vectors
//! route a lower-EL (EL0) synchronous exception — an `svc #0` syscall — to
//! `svc_dispatch`, which extracts x8=num / x0..x3=args (the easyrt aarch64 ABI),
//! calls the shared `crate::syscall::dispatch`, and writes the result back to x0.
//! IRQs (from the timer) go to `irq_entry`, which calls sched::preempt.

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    msr daifset, #0xf
    // Every core (BSP + APs) enters here: qemu -machine virt,secure=on starts all
    // of them at the reset vector in EL3; -machine virt,virtualization=on (no
    // secure) starts them directly at EL2. Read MPIDR.aff0 (core index) early.
    mrs x10, mpidr_el1
    and x10, x10, #0xff
    // If we already run at EL2 (no EL3), skip the EL3 setup and enter the VHE
    // host path directly.
    mrs x11, CurrentEL
    lsr x11, x11, #2
    cmp x11, #2
    b.eq el2_entry
    mov x0, #0x430
    msr scr_el3, x0
    // GICv3: allow EL1 to use the ICC_* system registers (ICC_SRE_EL3.Enable=1).
    // Probe GICD_PIDR2[7:4] (arch revision): GICv2's frame is 4 KiB (PIDR2 at
    // 0xFE8, rev 2); only touch the 64 KiB GICv3 offset 0xFFE8 when it is not v2.
    mov x2, #0x08000000
    ldr w1, [x2, #0xfe8]
    lsr w1, w1, #4
    and w1, w1, #0xf
    cmp w1, #2
    b.eq 1f
    add x2, x2, #0xf000
    ldr w1, [x2, #0xfe8]
    lsr w1, w1, #4
    and w1, w1, #0xf
    cmp w1, #3
    b.ne 1f
    mov x0, #0xf
    msr icc_sre_el3, x0
    isb
1:
    // If the machine implements EL2 (e.g. qemu virt,virtualization=on), run the
    // kernel at EL2 with VHE (HCR_EL2.E2H=1, TGE=1): the kernel uses the same
    // EL1-named system registers (aliased) and gains stage-2 virtualization
    // for VCPU objects. Without EL2, stay at EL1 as before.
    mrs x0, id_aa64pfr0_el1
    lsr x0, x0, #8
    and x0, x0, #0xf
    cbz x0, el1_drop
    // Enable EL2 in Secure state (SCR_EL3.EEL2, bit 18).
    mov x0, #0x430
    orr x0, x0, #(1 << 18)
    msr scr_el3, x0
    mov x0, #0x3c9
    msr spsr_el3, x0
    ldr x0, =el2_entry
    msr elr_el3, x0
    eret
el2_entry:
    // VHE host: RW(31) | TGE(27) | E2H(34)
    mov x0, #(1 << 27)
    orr x0, x0, #(1 << 31)
    movk x0, #4, lsl #32
    msr hcr_el2, x0
    msr cptr_el2, xzr
    // Allow EL1 (VHE host) and EL0 tasks to read the physical/virtual counter
    // (CNTPCT_EL0 / CNTVCT_EL0). Without CNTHCTL_EL2.EL1PCTEN/EL1PCEN (bits
    // 0/1) the kernel's own arch_counter() traps at EL2, and without
    // CNTKCTL_EL1.EL0PCTEN/EL0VCTEN (bits 0/1) user tasks reading the counter
    // (easyos mcbench / seL4-style cycle counters) trap to EL1.
    mov x0, #3
    msr cnthctl_el2, x0
    msr cntkctl_el1, x0
    isb
    b el1_entry
el1_drop:
    mov x0, #0x3c5
    msr spsr_el3, x0
    ldr x0, =el1_entry
    msr elr_el3, x0
    eret
el1_entry:
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    // Allow EL0 reads of CNTVCT_EL0 (seL4 sel4bench / easyos mcbench read the
    // arch counter from user mode).
    mov x0, #3
    msr cntkctl_el1, x0
    isb
    ldr x1, =_vectors
    msr vbar_el1, x1
    // Under VHE (E2H=1, TGE=1) exceptions from EL0 are taken to EL2 using
    // VBAR_EL2; VBAR_EL1 is not aliased to VBAR_EL2, so set it too when the
    // kernel runs at EL2.
    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne 3f
    msr vbar_el2, x1
3:
    isb
    cbnz x10, ap_entry_asm
    ldr x1, =_stack_top
    mov sp, x1
    bl kmain_arm
1:  wfe
    b 1b

// Application-processor entry (EL1): per-core stack from AP_STACKS[core], then
// the Rust per-core bring-up (MMU + GIC + timer + scheduler loop).
ap_entry_asm:
    ldr x1, =AP_STACKS
    mov x2, #32768
    add x1, x1, x2
    mul x2, x10, x2
    add sp, x1, x2
    mov x0, x10
    bl ap_entry_arm
2:  wfe
    b 2b

    .balign 2048
.global _vectors
_vectors:
    // Current EL SP0 (unused EL1t): sync, IRQ, FIQ, SError
    .balign 0x80
    b sync_unexp
    .balign 0x80
    b irq_entry
    .balign 0x80
    b irq_entry          // FIQ: GICv3 Group 0 interrupts arrive as FIQ
    .balign 0x80
    b sync_unexp
    // Current EL SPx (EL1h): kernel-mode exceptions
    .balign 0x80
    b sync_unexp
    .balign 0x80
    b irq_entry
    .balign 0x80
    b irq_entry          // FIQ
    .balign 0x80
    b sync_unexp
    // Lower EL AArch64 (EL0): user syscalls (svc) + timer IRQ
    .balign 0x80
    b svc_entry
    .balign 0x80
    b irq_entry
    .balign 0x80
    b irq_entry          // FIQ
    .balign 0x80
    b sync_unexp
    // Lower EL AArch32 (unused)
    .balign 0x80
    b sync_unexp
    .balign 0x80
    b irq_entry
    .balign 0x80
    b irq_entry          // FIQ
    .balign 0x80
    b sync_unexp

// Save x0..x30 + elr/spsr/sp_el0. Frame padded to 36*8=288 bytes (16-aligned) so
// Rust memcpy/memset using stp q0 (which requires 16-byte alignment) never faults;
// Frame layout matches the Rust TrapFrame struct (x0..x30, elr, spsr, sp_el0, sp).
.macro SAVE_FRAME
    sub sp, sp, #(36*8)
    stp x0,x1,[sp,#16*0]
    stp x2,x3,[sp,#16*1]
    stp x4,x5,[sp,#16*2]
    stp x6,x7,[sp,#16*3]
    stp x8,x9,[sp,#16*4]
    stp x10,x11,[sp,#16*5]
    stp x12,x13,[sp,#16*6]
    stp x14,x15,[sp,#16*7]
    stp x16,x17,[sp,#16*8]
    stp x18,x19,[sp,#16*9]
    stp x20,x21,[sp,#16*10]
    stp x22,x23,[sp,#16*11]
    stp x24,x25,[sp,#16*12]
    stp x26,x27,[sp,#16*13]
    stp x28,x29,[sp,#16*14]
    mrs x21, elr_el1
    mrs x22, spsr_el1
    mrs x23, sp_el0
    stp x30,x21,[sp,#16*15]
    stp x22,x23,[sp,#16*16]
    add x24, sp, #(36*8)
    str x24, [sp,#16*17]
.endm

.macro RESTORE_FRAME
    mov sp, x0
    ldp x22,x23,[sp,#16*16]
    ldp x30,x21,[sp,#16*15]
    msr elr_el1, x21
    msr spsr_el1, x22
    msr sp_el0, x23
    ldp x28,x29,[sp,#16*14]
    ldp x26,x27,[sp,#16*13]
    ldp x24,x25,[sp,#16*12]
    ldp x22,x23,[sp,#16*11]
    ldp x20,x21,[sp,#16*10]
    ldp x18,x19,[sp,#16*9]
    ldp x16,x17,[sp,#16*8]
    ldp x14,x15,[sp,#16*7]
    ldp x12,x13,[sp,#16*6]
    ldp x10,x11,[sp,#16*5]
    ldp x8,x9,[sp,#16*4]
    ldp x6,x7,[sp,#16*3]
    ldp x4,x5,[sp,#16*2]
    ldp x2,x3,[sp,#16*1]
    ldp x0,x1,[sp,#16*0]
    // Original SP = frame_base + FRAME_SIZE (SAVE did sub sp,#FRAME from it). sp is
    // still frame_base here (the ldps use offsets, no writeback), so add FRAME_SIZE.
    // Using x18 for this was the bug: the frame restores x18, clobbering it.
    add sp, sp, #(36*8)
    eret
.endm

.balign 4
svc_entry:
    msr daifset, #0x2          // mask IRQs for the whole syscall (no mid-syscall preempt)
    SAVE_FRAME
    mov x0, sp
    bl svc_handler
    RESTORE_FRAME

.balign 4
irq_entry:
    SAVE_FRAME
    mov x0, sp
    bl irq_handler_arm
    RESTORE_FRAME

.balign 4
sync_unexp:
    mrs x0, esr_el1
    mrs x1, elr_el1
    bl sync_unexp_handler
1:  wfe
    b 1b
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
        unsafe { (&raw const (*crate::arch::aarch64::smp::AP_STACKS.get())[c] as u64) + 32768 }
    }
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct TrapFrame { pub x: [u64; 31], pub elr: u64, pub spsr: u64, pub sp_el0: u64, pub sp: u64, pub _pad536: u64 }


/// Shared kernel page-table root (set by the BSP in `mmu_on`). APs load the
/// same root into their TTBR0 so kernel identity mappings and every task's
/// VSpace views are identical on all cores.
pub static KERNEL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

unsafe fn mmu_on() {
    // mmu_on_t0sz16: 4-level page tables (L0-top) with T0SZ=16 (48-bit VA) so the
    // user VA base 0x80_0000_0000 (512 GiB) is reachable AND the low identity map
    // (kernel at 0x4000_0000, UART/GIC MMIO) still works. new_kernel_space builds
    // L0[0]->L1 with 1 GiB blocks: L1[0]=0..1GiB device, L1[1]=1..2GiB normal (kernel).
    let root = crate::arch::aarch64::paging::boot_root();
    KERNEL_ROOT.store(root, core::sync::atomic::Ordering::SeqCst);
    mmu_on_root(root);
}

unsafe fn mmu_on_root(root: u64) {
    const MAIR: u64 = 0x00FF;
    // T0SZ=16 -> 48-bit VA, 4 levels; IRGN0/ORGN0=WB, SH0=inner; IPS=40-bit.
    const TCR: u64 = 16 | (1 << 8) | (1 << 10) | (3 << 12) | (2u64 << 32);
    core::arch::asm!(
        "msr mair_el1, {m}", "msr tcr_el1, {t}", "msr ttbr0_el1, {l}",
        "dsb sy", "isb", "ic iallu", "tlbi vmalle1", "dsb sy", "isb",
        "mrs x0, sctlr_el1", "bic x0, x0, #4", "bic x0, x0, #0x1000", "bic x0, x0, #2",
        // PAN (SCTLR_EL1.SPAN=0 + SCTLR_EL1.PAN=1 where FEAT_PAN is present):
        // the kernel never dereferences user VAs directly (all user copies go
        // through probe_user_paddr), so privileged loads/stores to EL0 pages
        // must fault. Probe ID_AA64MMFR1_EL1.PAN[23:20] first so the write to
        // the PAN bit is a no-op on CPUs without the feature.
        "mrs x1, id_aa64mmfr1_el1", "lsr x1, x1, #20", "and x1, x1, #0xf",
        "cbz x1, 1f",
        "bic x0, x0, #(1 << 23)", // SPAN=0: PAN applies at EL0 too
        "orr x0, x0, #(1 << 22)", // PAN=1
        "1:",
        "orr x0, x0, #1", "msr sctlr_el1, x0", "isb",
        m = in(reg) MAIR, t = in(reg) TCR, l = in(reg) root,
    );
}

/// Per-core bring-up for an application processor (called from `_start` in EL1
/// on every non-BSP core): waits until the BSP has built the shared kernel page
/// tables, turns on the MMU with that root, waits for the scheduler release
/// (`AP_GO`), sets up the banked GIC interface + generic timer, and enters the
/// per-core scheduler loop.
#[no_mangle]
pub extern "C" fn ap_entry_arm(core: u64) -> ! {
    use core::sync::atomic::Ordering;
    let c = (core as usize) & 7;
    loop {
        if KERNEL_ROOT.load(Ordering::SeqCst) != 0 { break; }
        unsafe { core::arch::asm!("yield", options(nomem, nostack)); }
    }
    unsafe {
        mmu_on_root(KERNEL_ROOT.load(Ordering::SeqCst));
        crate::arch::aarch64::cpu::enable_fpu();
        crate::arch::aarch64::timer::gic_init_cpu();
        crate::arch::aarch64::timer::init_cpu();
    }
    while !crate::smp::AP_GO.load(Ordering::SeqCst) {
        unsafe { core::arch::asm!("yield", options(nomem, nostack)); }
    }
    crate::arch::aarch64::smp::AP_ONLINE.fetch_add(1, Ordering::SeqCst);
    crate::sched::ap_scheduler_loop(c);
}

fn trapwords_arm(f: &TrapFrame) -> [u64; crate::arch::TRAP_WORDS] {
    let mut w = [0u64; crate::arch::TRAP_WORDS];
    for i in 0..31 { w[i] = f.x[i]; }
    w[31] = f.elr;
    w[32] = f.spsr;
    w[33] = f.sp_el0;
    w[34] = f.sp;
    w
}
fn words_apply_arm(f: &mut TrapFrame, w: &[u64]) {
    for i in 0..31 { if i < w.len() { f.x[i] = w[i]; } }
    if w.len() > 31 { f.elr = w[31]; }
    if w.len() > 32 { f.spsr = w[32]; }
    if w.len() > 33 { f.sp_el0 = w[33]; }
    if w.len() > 34 { f.sp = w[34]; }
}

/// EL0 synchronous exception (svc #0): extract the easyrt aarch64 ABI and run the
/// shared syscall dispatcher. x8=num, x0..x4=args, result -> x0.
#[no_mangle]
pub extern "C" fn svc_handler(f: &mut TrapFrame) -> *mut TrapFrame {
    crate::benchmark::entry_hook();
    // The lower-EL synchronous vector serves BOTH svc (EC=0x15) and user faults
    // (data abort EC=0x24/0x25, instruction abort 0x20/0x21, etc). Non-SVC = a fault:
    // delegate/kill the offending task (like x86's page-fault path) instead of
    // dispatching a bogus syscall, so a crashing service does not take the kernel down.
    let esr: u64;
    unsafe { core::arch::asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack)); }
    let ec = (esr >> 26) & 0x3f;
    let tid = crate::sched::cur_tid();
    if ec != 0x15 {
        let far: u64;
        unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack)); }
        let w = trapwords_arm(f);
        crate::sched::save_current_user_context(&w);
        crate::sched::deliver_user_fault(&w, ec, far, f.elr, esr);
        crate::sched::finish_user_trap();
    }
    if tid == 0 { return f as *mut TrapFrame; }
    let w = trapwords_arm(f);
    crate::sched::save_current_user_context(&w);
    // seL4 c_handle_fastpath_call/reply_recv: common same-core Call/ReplyRecv
    // bypasses the generic invocation decoder (works on aarch64 too; the
    // fastpath returns here and finish_user_trap returns to user mode).
    if crate::sched::valid_tid(tid) && crate::syscall::fastpath_try(tid) {
        crate::sched::finish_user_trap();
    }
    let scno = crate::regs::get(&w, crate::regs::SCNO_REG);
    crate::syscall::dispatch(tid, scno);
    // Return through the scheduler on this CPU's static kernel stack.
    crate::sched::finish_user_trap();
}

/// Timer IRQ: charge a preemption (full preemptive switch is the next stage; for
/// now re-arm the timer and yield so user tasks make progress).
#[no_mangle]
pub extern "C" fn irq_handler_arm(f: &mut TrapFrame) -> *mut TrapFrame {
    crate::benchmark::entry_hook();
    let from_user = (f.spsr & 0xf) == 0;
    if from_user {
        let w = trapwords_arm(f);
        crate::sched::save_current_user_context(&w);
        let _ = irq_handler_arm_inner(f);
        crate::sched::finish_user_trap();
    }
    irq_handler_arm_inner(f)
}

fn irq_handler_arm_inner(f: &mut TrapFrame) -> *mut TrapFrame {
    // GICv2: acknowledge, re-arm the CNTP timer, EOI. Then wake sleepers and charge
    // a preemption so a blocked/sleeping task yields to the next runnable one.
    let iar = crate::arch::aarch64::timer::irq_ack();
    let intid = iar & 0x3ff;
    if intid == crate::arch::aarch64::smp::TLB_SHOOTDOWN_SGI {
        // TLB shootdown IPI: flush this core's TLB for the current space, then
        // EOI + return to the interrupted context (no timer re-arm). Epoch
        // begin/ack gives the initiator synchronous completion semantics.
        let ep = crate::sched::tlb_shootdown_begin();
        crate::arch::aarch64::smp::tlb_shootdown_flush();
        crate::sched::tlb_shootdown_ack(ep);
        crate::arch::aarch64::timer::irq_eoi(iar);
        return f as *mut TrapFrame;
    }
    if intid == crate::arch::aarch64::smp::RESCHED_SGI {
        crate::arch::aarch64::timer::irq_eoi(iar);
        let from_user = (f.spsr & 0xf) == 0;
        crate::sched::preempt(from_user);
        return f as *mut TrapFrame;
    }
    // seL4 VPPIEvent (virtual timer PPI 27) / VGICMaintenance (INTID 25):
    // deliver a VCPU fault to the current thread's fault endpoint when it has
    // a bound VCPU (the guest is the thread's EL1 context).
    if intid == 27 || intid == 25 {
        let tid = crate::sched::cur_tid();
        let has_vcpu = tid != 0 && crate::sched::task_ref(tid).vcpu_obj != 0;
        if has_vcpu {
            {
                // seL4 VPPIEvent: mask the PPI and record vppi_masked until
                // the VMM acks it via VCPU_AckVPPI.
                if intid == 27 {
                    if let Some(h) = crate::object::vcpu_handle(crate::sched::task_ref(tid).vcpu_obj) {
                        crate::arch::aarch64::vmm::mask_vppi_event(h, 27);
                    }
                }
                let t = crate::sched::task_mut(tid);
                t.fault = if intid == 27 {
                    crate::object::FaultInfo {
                        ty: crate::abi::FAULT_VPPI_EVENT, number: 27,
                        ..crate::object::FaultInfo::null()
                    }
                } else {
                    // seL4 VGICMaintenance: idxValid from GICH_EISR; without a
                    // valid LR index the fault carries IDX = -1.
                    let (idx, valid) = crate::arch::aarch64::vmm::vgic_maintenance_idx();
                    crate::object::FaultInfo {
                        ty: crate::abi::FAULT_VGIC_MAINTENANCE,
                        number: idx, code: if valid { 1 } else { 0 },
                        ..crate::object::FaultInfo::null()
                    }
                };
                t.lookup_fault = crate::error::LookupFault::none();
            }
            crate::arch::aarch64::timer::irq_eoi(iar);
            crate::syscall::handle_fault_pub(tid);
            return f as *mut TrapFrame;
        }
        crate::arch::aarch64::timer::irq_eoi(iar);
        return f as *mut TrapFrame;
    }
    // Device IRQ (GIC SPI, INTID >= 32): deliver to the Notification bound to
    // that INTID via IRQHandler and EOI, without touching the timer.
    // seL4 handleInterrupt: mask the line before signalling (IRQSignal ->
    // maskInterrupt(true)); IRQHandler_AckIRQ unmasks it again. Without the
    // mask a level-triggered SPI would re-enter the handler immediately.
    if intid >= 32 && intid != 1023 {
        let irq = intid as u8;
        if let Some(nid) = crate::object::notification_for_irq(irq) {
            // seL4: mask the line on delivery for GICv2 only (GICv3 keeps the
            // distributor enable and relies on the CPU-interface EOI).
            if !crate::arch::aarch64::timer::gic_v3() {
                let _ = crate::arch::aarch64::timer::gic_mask(irq as u32, true);
            }
            crate::object::notify(nid);
        }
        crate::arch::aarch64::timer::irq_eoi(iar);
        return f as *mut TrapFrame;
    }
    // seL4 MCS IRQTimer: ackDeadlineIRQ (CNTP_CVAL = MAX) then charge budget;
    // schedule() reprogrammes the one-shot deadline via setNextInterrupt.
    crate::arch::aarch64::timer::ack_deadline();
    if intid != 1023 {
        crate::arch::aarch64::timer::irq_eoi(iar);
    }
    crate::clock::tick();
    // Deliver the timer tick to any notification bound to IRQ 0 (same
    // convention as x86_64's timer path: a ring-3 timer server binds IRQ 0).
    if let Some(nid) = crate::object::notification_for_irq(0) {
        crate::object::notify(nid);
    }
    // MCS: charge the running task's scheduling-context budget each tick and
    // replenish expired periods (same as x86_64's timer path).
    let _ = crate::sched::sc_tick(crate::clock::now());
    let _ = crate::sched::domain_tick();
    // easyos extension P1-2: fire armed notification timers.
    let _ = crate::extension::timer_notify::fire_due(crate::clock::now());
    // Preempt only when the IRQ interrupted EL0 user code. Taking a preemption inside
    // the kernel (e.g. during a syscall) can switch away mid-syscall and corrupt the
    // frame/return value; x86 likewise never preempts kernel code.
    let from_user = (f.spsr & 0xf) == 0; // EL0t
    // Remote stall request (seL4 remoteTCBStall): acknowledge only when it is
    // safe to yield (user mode); the caller reschedules away.
    let _ = crate::sched::service_stall_request(from_user);
    crate::sched::preempt(from_user);
    if !from_user {
        // Interrupted kernel/idle context: this path does not go through
        // finish_user_trap(), so re-arm the deadline here (the idle loop's
        // schedule() would also do it).
        crate::sched::mcs::set_next_interrupt();
    }
    // If preempt() switched away and later back, execution resumes HERE for THIS task
    // and we return THIS task's frame. Each task returns its own on-stack frame.
    f as *mut TrapFrame
}

#[no_mangle]
pub extern "C" fn sync_unexp_handler(esr: u64, elr: u64) -> ! {
    let spsr: u64;
    unsafe { core::arch::asm!("mrs {}, spsr_el1", out(reg) spsr, options(nomem, nostack)); }
    crate::serial::write_str("\n[mk-arm] unexpected exception esr=");
    crate::serial::write_hex(esr);
    crate::serial::write_str(" elr=");
    crate::serial::write_hex(elr);
    crate::serial::write_str(" spsr=");
    crate::serial::write_hex(spsr);
    crate::serial::write_str("\n");
    loop { unsafe { core::arch::asm!("wfe", options(nomem, nostack)); } }
}

/// P4.15: true when the boot-time SMMUv3 bring-up succeeded (QEMU virt with
/// `-machine virt,iommu=smmuv3` and a valid DTB SMMU node).
pub static SMMU_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[no_mangle]
pub extern "C" fn kmain_arm() -> ! {
    unsafe {
        mmu_on();
        crate::serial::init();
        crate::serial::write_str("\n[mk-arm] full microkernel core on aarch64 (vectors installed)\n");
        crate::pmm::init(0);
        // Reserve the boot DTB page(s): qemu places the DTB inside RAM and the
        // PMM would otherwise hand those frames to the kernel pool/untyped.
        crate::pmm::reserve_range(0x4800_0000, 0x100000);
        crate::pmm::report();
        crate::pmm::init_kernel_pool(1024);
        if !crate::object::init_object_table() {
            crate::serial::write_str("[mk-arm] PANIC: object table region alloc failed\n");
        }
        crate::clock::init(100);
        // Platform (virtio-mmio) description from the boot DTB (qemu pins it at
        // 0x4800_0000): a ring-3 driver requests a Device cap for a slot.
        crate::platform::set_dtb(0x4800_0000);
        crate::acpi::probe_topology(0x4800_0000);
        // P4.15: real SMMUv3 bring-up when the DTB describes one (QEMU
        // -machine virt,iommu=smmuv3 has smmuv3@9050000). Create an IOMMU
        // domain (stage-2 root + STE table), write a stage-2 SID 0 STE,
        // program SMMU CR0/STRTAB_BASE/STRTAB_BASE_CFG, poll CR0ACK, verify
        // the stage-2 map/translate/unmap path, check GERROR for fault status
        // and store the domain so the root task receives it as the master
        // IOSpace cap (seL4 CapIOSpace semantic analogue).
        let smmu_base = crate::acpi::iommu_base();
        if smmu_base != 0 {
            if let Some(root) = crate::vmm::iommu_create() {
                let ok_ste = crate::vmm::iommu_attach(root, 0);
                let ok_prog = crate::vmm::iommu_platform_attach_at(root, 0);
                // Exercise the stage-2 I/O page table behind the STE: map a
                // scratch IOVA, translate it, unmap it (all page-table only).
                let scratch = 0x4000_0000u64;
                let ok_map = crate::vmm::iommu_map(root, scratch, scratch, 0x1000, 1 | 2);
                let ok_tr = crate::vmm::iommu_translate(root, scratch).map(|(p, _)| p) == Some(scratch);
                let ok_un = crate::vmm::iommu_unmap(root, scratch);
                let ok_ste_rb = match crate::vmm::iommu_context(root, 0) {
                    Some((present, s2ttb, s2aa64)) => present && s2ttb == (root & 0x000f_ffff_ffff_fff0) && s2aa64 == 1,
                    None => false,
                };
                if ok_ste && ok_prog {
                    crate::extension::aarch64::iommu::install_boot_root(root);
                    crate::vmm::iommu_platform_attach_at(root, 0);
                }
                crate::serial::write_str("[mk-arm] SMMU base=");
                crate::serial::write_hex(smmu_base);
                crate::serial::write_str(" ste=");
                crate::serial::write_u32(ok_ste as u32);
                crate::serial::write_str(" prog=");
                crate::serial::write_u32(ok_prog as u32);
                crate::serial::write_str(" map=");
                crate::serial::write_u32(ok_map as u32);
                crate::serial::write_str(" tr=");
                crate::serial::write_u32(ok_tr as u32);
                crate::serial::write_str(" un=");
                crate::serial::write_u32(ok_un as u32);
                crate::serial::write_str(" sterb=");
                crate::serial::write_u32(ok_ste_rb as u32);
                if let Some((id, cr0, cr0ack, strtab, cfg)) = crate::extension::aarch64::iommu::smmu_regs(smmu_base) {
                    crate::serial::write_str(" id=");
                    crate::serial::write_hex(id as u64);
                    crate::serial::write_str(" cr0=");
                    crate::serial::write_hex(cr0 as u64);
                    crate::serial::write_str(" ack=");
                    crate::serial::write_hex(cr0ack as u64);
                    crate::serial::write_str(" strtab=");
                    crate::serial::write_hex(strtab);
                    crate::serial::write_str(" cfg=");
                    crate::serial::write_hex(cfg as u64);
                }
                crate::serial::write_str("\n");
                if let Some((g, gn)) = crate::extension::aarch64::iommu::smmu_gerror(smmu_base) {
                    crate::serial::write_str("[mk-arm] SMMU gerror=");
                    crate::serial::write_hex(g as u64);
                    crate::serial::write_str(" gerrorn=");
                    crate::serial::write_hex(gn as u64);
                    crate::serial::write_str(" clr=");
                    crate::serial::write_u32(crate::extension::aarch64::iommu::smmu_clear_gerror(smmu_base) as u32);
                    crate::serial::write_str("\n");
                }
                // Command queue: CFGI_STE + TLBI_S2_IPA + CMD_SYNC must be
                // consumed by the model (CMDQ_CONS advances); event queue
                // drain must see no pending fault (0 events) after the
                // scratch map/unmap.
                let ok_cfgi = crate::extension::aarch64::iommu::invalidate_ste(smmu_base, 0);
                let ok_tlbi = crate::extension::aarch64::iommu::invalidate_iotlb(smmu_base, 1, scratch);
                let mut first = (0u8, 0u32, 0u64);
                let n_ev = crate::extension::aarch64::iommu::evtq_drain(smmu_base, Some(&mut first));
                let ok_evt = n_ev == 0;
                crate::serial::write_str("[mk-arm] SMMU cmdq cfgi=");
                crate::serial::write_u32(ok_cfgi as u32);
                crate::serial::write_str(" tlbi=");
                crate::serial::write_u32(ok_tlbi as u32);
                crate::serial::write_str(" evtq_n=");
                crate::serial::write_u32(n_ev as u32);
                crate::serial::write_str("\n");
                let all = ok_ste && ok_prog && ok_map && ok_tr && ok_un && ok_ste_rb && ok_cfgi && ok_tlbi && ok_evt;
                SMMU_READY.store(all, core::sync::atomic::Ordering::SeqCst);
                if all {
                    crate::serial::write_str("[mk-arm] SMMU_OK\n");
                }
            }
        }
        crate::vmm::init();
        crate::serial::write_str("[mk-arm] virtio slots=");
        crate::serial::write_u32(crate::platform::slot_count() as u32);

        crate::serial::write_str("\nRUST-MK-ARM-OK\n");
        crate::arch::aarch64::smp::AP_GO.store(true, core::sync::atomic::Ordering::SeqCst);
    }
    el0_ping_selftest();
}

#[no_mangle]
pub extern "C" fn el0_ping_selftest() -> ! {
    match crate::boot::module(0, 0) {
        Some((pa, sz)) => {
            crate::serial::write_str("[mk-arm] booting root task from initrd paddr=");
            crate::serial::write_u32(pa as u32);
            crate::serial::write_str(" size=");
            crate::serial::write_u32(sz as u32);
            crate::serial::write_str("\n");
            crate::arch::aarch64::timer::bring_up();
            if !crate::boot_task::load_and_run(pa, sz) {
                crate::serial::write_str("[mk-arm] boot_task: no loadable root task\n");
            }
            loop { crate::arch::idle_halt(); }
        }
        None => {
            crate::serial::write_str("[mk-arm] no initrd; idle\n");
            loop { crate::arch::idle_halt(); }
        }
    }
}
