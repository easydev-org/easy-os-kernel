
    .section .text
    // fn switch_context(old_sp, new_sp, old_fpu, new_fpu, *meta)
    //   a0=old_sp  a1=new_sp  a2/a3 unused  a4=*meta
    // Saves callee-saved s0..s11 (x8,x9,x18..x27) + ra (x1) + sp into *old_sp,
    // installs new_sp, writes satp from meta.cr3 (if nonzero), restores.
    .global switch_context
switch_context:
    addi sp, sp, -112
    sd ra,   0(sp)
    sd s0,   8(sp)
    sd s1,  16(sp)
    sd s2,  24(sp)
    sd s3,  32(sp)
    sd s4,  40(sp)
    sd s5,  48(sp)
    sd s6,  56(sp)
    sd s7,  64(sp)
    sd s8,  72(sp)
    sd s9,  80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)
    mv t0, sp
    sd t0, 0(a0)         // *old_sp = current sp
    // Save outgoing FP state (f0..f31, fcsr, frm) into *old_fpu (a2) when the
    // FPU is enabled (mstatus.FS != 0; cpu::enable_fpu sets FS=Dirty).
    csrr t0, mstatus
    srli t0, t0, 13
    andi t0, t0, 3
    beqz t0, .Lrv_fp_saved
    fsd f0,   0(a2)
    fsd f1,   8(a2)
    fsd f2,  16(a2)
    fsd f3,  24(a2)
    fsd f4,  32(a2)
    fsd f5,  40(a2)
    fsd f6,  48(a2)
    fsd f7,  56(a2)
    fsd f8,  64(a2)
    fsd f9,  72(a2)
    fsd f10, 80(a2)
    fsd f11, 88(a2)
    fsd f12, 96(a2)
    fsd f13,104(a2)
    fsd f14,112(a2)
    fsd f15,120(a2)
    fsd f16,128(a2)
    fsd f17,136(a2)
    fsd f18,144(a2)
    fsd f19,152(a2)
    fsd f20,160(a2)
    fsd f21,168(a2)
    fsd f22,176(a2)
    fsd f23,184(a2)
    fsd f24,192(a2)
    fsd f25,200(a2)
    fsd f26,208(a2)
    fsd f27,216(a2)
    fsd f28,224(a2)
    fsd f29,232(a2)
    fsd f30,240(a2)
    fsd f31,248(a2)
    frcsr t0
    sd t0, 256(a2)
.Lrv_fp_saved:
    mv sp, a1            // switch to new task's stack
    // Load incoming task's satp from meta.cr3 (0 = skip).
    ld t0, 0(a4)
    beqz t0, 1f
    // satp = MODE(8=Sv39)<<60 | PPN. cr3 is already a phys root; set satp.
    li t1, 8
    slli t1, t1, 60
    srli t2, t0, 12
    li t3, 0x0FFFFFFFFFFFF
    and t2, t2, t3
    or t1, t1, t2
    csrw satp, t1
    sfence.vma
1:
    // Restore incoming FP state from *new_fpu (a3) when the FPU is enabled.
    csrr t0, mstatus
    srli t0, t0, 13
    andi t0, t0, 3
    beqz t0, .Lrv_fp_restored
    fld f0,   0(a3)
    fld f1,   8(a3)
    fld f2,  16(a3)
    fld f3,  24(a3)
    fld f4,  32(a3)
    fld f5,  40(a3)
    fld f6,  48(a3)
    fld f7,  56(a3)
    fld f8,  64(a3)
    fld f9,  72(a3)
    fld f10, 80(a3)
    fld f11, 88(a3)
    fld f12, 96(a3)
    fld f13,104(a3)
    fld f14,112(a3)
    fld f15,120(a3)
    fld f16,128(a3)
    fld f17,136(a3)
    fld f18,144(a3)
    fld f19,152(a3)
    fld f20,160(a3)
    fld f21,168(a3)
    fld f22,176(a3)
    fld f23,184(a3)
    fld f24,192(a3)
    fld f25,200(a3)
    fld f26,208(a3)
    fld f27,216(a3)
    fld f28,224(a3)
    fld f29,232(a3)
    fld f30,240(a3)
    fld f31,248(a3)
    ld t0, 256(a3)
    fscsr t0
.Lrv_fp_restored:
    // Point mscratch at THIS task's kernel-stack top so a trap taken while it
    // runs builds its TrapFrame on its own stack. Without this every task shared
    // one _exc_stack_top, so a preempting task's trap overwrote the previous
    // task's saved frame and the resume mret'd through a corrupt frame (bootinit
    // stalled right after spawning the fs once blk preempted it).
    ld t0, 24(a4)        // meta.kstack_top
    beqz t0, 2f
    csrw mscratch, t0
2:
    // Load the incoming task's TLS base (tp) when nonzero.
    ld t0, 40(a4)
    beqz t0, 3f
    mv tp, t0
3:
    ld ra,   0(sp)
    ld s0,   8(sp)
    ld s1,  16(sp)
    ld s2,  24(sp)
    ld s3,  32(sp)
    ld s4,  40(sp)
    ld s5,  48(sp)
    ld s6,  56(sp)
    ld s7,  64(sp)
    ld s8,  72(sp)
    ld s9,  80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 112
    ret
