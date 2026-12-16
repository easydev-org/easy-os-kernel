//! riscv64 full-kernel entry + M-mode trap vector.
//! `_start` (M-mode, hart 0) sets up the stack, installs `mtvec`, then calls
//! `kmain_rv`. The trap vector saves the full GPR set + mepc/mstatus/mcause/mtval,
//! and dispatches:
//!   * machine-timer interrupt (mcause bit63 set, code 7)  -> irq_handler_rv
//!   * ecall from U-mode (mcause=8)                          -> syscall dispatch
//!   * anything else                                         -> fault/unexpected
//! Syscall ABI matches easyrt riscv64: a7=num, a0..a3=args, a0=result.

use core::ptr;

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    // Only hart 0 boots; park the rest (mhartid in a0 is not meaningful for smp yet).
    csrr t0, mhartid
    bnez t0, park
    // sp = _stack_top
    la sp, _stack_top
    // mtvec = trap_vector (direct mode)
    la t0, trap_vector
    csrw mtvec, t0
    // a1 holds the DTB physical address at boot (qemu).
    mv s0, a1
    call kmain_rv
park:
1:  wfi
    j 1b

    .balign 4
trap_vector:
    // Save x1..x31 into a TrapFrame on the stack. We reserve 34 slots (16 GPRs of
    // interest + mepc/mstatus/mcause/mtval) = 272 bytes; 16-byte aligned.
    addi sp, sp, -288
    sd x1,   0(sp)
    sd x3,   8(sp)
    sd x4,  16(sp)
    sd x5,  24(sp)
    sd x6,  32(sp)
    sd x7,  40(sp)
    sd x8,  48(sp)
    sd x9,  56(sp)
    sd x10, 64(sp)
    sd x11, 72(sp)
    sd x12, 80(sp)
    sd x13, 88(sp)
    sd x14, 96(sp)
    sd x15,104(sp)
    sd x16,112(sp)
    sd x17,120(sp)
    sd x18,128(sp)
    sd x19,136(sp)
    sd x20,144(sp)
    sd x21,152(sp)
    sd x22,160(sp)
    sd x23,168(sp)
    sd x24,176(sp)
    sd x25,184(sp)
    sd x26,192(sp)
    sd x27,200(sp)
    sd x28,208(sp)
    sd x29,216(sp)
    sd x30,224(sp)
    sd x31,232(sp)
    // save the original sp (before this frame) at slot 240
    addi t0, sp, 288
    sd t0, 240(sp)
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

    // restore
    ld t0, 248(sp)
    csrw mepc, t0
    ld t0, 256(sp)
    csrw mstatus, t0
    ld x1,   0(sp)
    ld x3,   8(sp)
    ld x4,  16(sp)
    ld x5,  24(sp)
    ld x6,  32(sp)
    ld x7,  40(sp)
    ld x8,  48(sp)
    ld x9,  56(sp)
    ld x10, 64(sp)
    ld x11, 72(sp)
    ld x12, 80(sp)
    ld x13, 88(sp)
    ld x14, 96(sp)
    ld x15,104(sp)
    ld x16,112(sp)
    ld x17,120(sp)
    ld x18,128(sp)
    ld x19,136(sp)
    ld x20,144(sp)
    ld x21,152(sp)
    ld x22,160(sp)
    ld x23,168(sp)
    ld x24,176(sp)
    ld x25,184(sp)
    ld x26,192(sp)
    ld x27,200(sp)
    ld x28,208(sp)
    ld x29,216(sp)
    ld x30,224(sp)
    ld x31,232(sp)
    addi sp, sp, 288
    mret
"#);

extern "C" { static _stack_top: u8; }

/// TrapFrame layout MUST match the asm above. Slots: x1,x3..x31 in order,
/// then [30]=orig_sp, [31]=mepc, [32]=mstatus, [33]=mcause, [34]=mtval.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub regs: [u64; 31], // x1..x31 but we store x1,x3..x31 (x2/sp is implied)
    pub orig_sp: u64,
    pub mepc: u64,
    pub mstatus: u64,
    pub mcause: u64,
    pub mtval: u64,
}
impl TrapFrame {
    #[inline] pub fn a(&self, i: usize) -> u64 {
        // a0..a7 = x10..x17 => regs index (x-1) for x>=3 is x-2... we stored x1,x3,x4..x31
        // regs[0]=x1, regs[1]=x3, regs[2]=x4, ..., so xN (N>=3) is regs[N-2].
        if i >= 3 { self.regs[i - 2] } else { 0 }
    }
    #[inline] pub fn set_a(&mut self, i: usize, v: u64) { if i >= 3 { self.regs[i - 2] = v; } }
}

const MCAUSE_MTI: u64 = 0x8000_0000_0000_0007;
const MCAUSE_ECALL_U: u64 = 8;

#[no_mangle]
pub extern "C" fn trap_handler_rv(f: &mut TrapFrame) -> *mut TrapFrame {
    let cause = f.mcause;
    if cause == MCAUSE_MTI {
        crate::arch::riscv64::timer::rearm();
        crate::clock::tick();
        crate::sched::wake_sleepers();
        let from_user = (f.mstatus & (3 << 11)) == 0; // MPP == U(00)
        crate::sched::preempt(from_user);
        return f;
    }
    if cause == MCAUSE_ECALL_U {
        let num = f.a(17); // a7
        let ret = crate::syscall::dispatch(num, f.a(10), f.a(11), f.a(12), f.a(13));
        f.set_a(10, ret);
        // mepc already points to the instruction AFTER ecall on riscv (the CSR is
        // set to the faulting PC; ecall is 4 bytes, so advance past it).
        f.mepc = f.mepc.wrapping_add(4);
        return f;
    }
    // User fault (page fault cause 12/13/15) or unexpected: delegate/kill.
    let far = f.mtval;
    let is_user_fault = matches!(cause, 12 | 13 | 15) || cause == 2; // inst/load/store/page fault
    if is_user_fault && (f.mstatus & (3 << 11)) == 0 {
        crate::sched::fault_current(far, f.mepc, cause);
        return f;
    }
    unsafe {
        crate::serial::write_str("\n[mk-rv] unexpected trap mcause=");
        crate::serial::write_hex(cause);
        crate::serial::write_str(" mepc=");
        crate::serial::write_hex(f.mepc);
        crate::serial::write_str("\n");
    }
    loop { unsafe { core::arch::asm!("wfi", options(nomem, nostack)); } }
}

#[no_mangle]
pub extern "C" fn kmain_rv(dtb: usize) -> ! {
    crate::serial::init();
    crate::serial::write_str("\n[mk-rv] full microkernel core on riscv64\n");
    // The DTB address must be known BEFORE pmm::init (it walks /memory to size RAM).
    crate::arch::riscv64::boot::set_dtb(dtb);
    crate::arch::riscv64::platform::set_dtb(dtb);
    crate::arch::riscv64::paging::mmu_on();
    crate::serial::write_str("[mk-rv] Sv39 MMU on\n");
    crate::pmm::init(0);
    crate::pmm::report();
    crate::clock::init(100);
    crate::object::init_boot_untyped(65536);
    crate::platform::scan_virtio();
    crate::serial::write_str("[mk-rv] virtio slots=");
    crate::serial::write_u32(crate::platform::slot_count() as u32);
    crate::serial::write_str(" heap=");
    crate::serial::write_str(if crate::heap::selftest() { "PASS" } else { "FAIL" });
    crate::serial::write_str("\nRUST-MK-RV-OK\n");
    crate::arch::riscv64::timer::bring_up();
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
