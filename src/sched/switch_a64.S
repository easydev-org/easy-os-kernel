
    .section .text
    // fn switch_context(old_sp, new_sp, old_fpu, new_fpu, *meta)
    //   x0=old_sp  x1=new_sp  x2=old_fpu  x3=new_fpu  x4=*meta
    // Saves callee-saved x19..x30 + sp into *old_sp, the 32 q-registers
    // (v0..v31) + FPSR + FPCR into *old_fpu, installs new_sp, restores the
    // incoming task's FP/SIMD state from *new_fpu. CPACR_EL1.FPEN=0b11 is set
    // at boot so these EL1 accesses are legal.
    .global switch_context
switch_context:
    sub sp, sp, #(13*8)
    stp x19, x20, [sp, #16*0]
    stp x21, x22, [sp, #16*1]
    stp x23, x24, [sp, #16*2]
    stp x25, x26, [sp, #16*3]
    stp x27, x28, [sp, #16*4]
    stp x29, x30, [sp, #16*5]
    mov x9, sp
    str x9, [x0]          // *old_sp = current sp
    // Save outgoing FP/SIMD: 32 x 128-bit q regs (512 bytes) + FPSR/FPCR.
    stp q0,  q1,  [x2, #0]
    stp q2,  q3,  [x2, #32]
    stp q4,  q5,  [x2, #64]
    stp q6,  q7,  [x2, #96]
    stp q8,  q9,  [x2, #128]
    stp q10, q11, [x2, #160]
    stp q12, q13, [x2, #192]
    stp q14, q15, [x2, #224]
    stp q16, q17, [x2, #256]
    stp q18, q19, [x2, #288]
    stp q20, q21, [x2, #320]
    stp q22, q23, [x2, #352]
    stp q24, q25, [x2, #384]
    stp q26, q27, [x2, #416]
    stp q28, q29, [x2, #448]
    stp q30, q31, [x2, #480]
    mrs x10, fpsr
    mrs x11, fpcr
    str x10, [x2, #512]
    str x11, [x2, #520]
    mov sp, x1            // switch to new task's stack
    // Load the incoming task's address space from SwitchMeta[0] (cr3/TTBR0), if set.
    // This makes each task run in its own page tables after a switch (EL0 context
    // switch): without it, a task resumed after another would use the wrong TTBR0.
    ldr x9, [x4, #0]      // meta.cr3 (0 = skip)
    cbz x9, 1f
    msr ttbr0_el1, x9
    // Flush TLB for the new ASID (simple: full invalidate; correctness over speed).
    tlbi vmalle1
    dsb sy
    isb
1:
    // Load the incoming task's TLS base (TPIDR_EL0) when nonzero.
    ldr x9, [x4, #40]
    cbz x9, 2f
    msr tpidr_el0, x9
2:
    // Restore incoming FP/SIMD state from *new_fpu (x3 was preserved through
    // the ttbr0/tpidr loads, which only touch x9).
    ldp q0,  q1,  [x3, #0]
    ldp q2,  q3,  [x3, #32]
    ldp q4,  q5,  [x3, #64]
    ldp q6,  q7,  [x3, #96]
    ldp q8,  q9,  [x3, #128]
    ldp q10, q11, [x3, #160]
    ldp q12, q13, [x3, #192]
    ldp q14, q15, [x3, #224]
    ldp q16, q17, [x3, #256]
    ldp q18, q19, [x3, #288]
    ldp q20, q21, [x3, #320]
    ldp q22, q23, [x3, #352]
    ldp q24, q25, [x3, #384]
    ldp q26, q27, [x3, #416]
    ldp q28, q29, [x3, #448]
    ldp q30, q31, [x3, #480]
    ldr x10, [x3, #512]
    ldr x11, [x3, #520]
    msr fpsr, x10
    msr fpcr, x11
    // At EL1h, sp IS sp_el1; the mov sp,x1 above already installed the incoming
    // task's kernel stack. Writing sp_el1 here would trap (EC=0 undefined).
    ldp x19, x20, [sp, #16*0]
    ldp x21, x22, [sp, #16*1]
    ldp x23, x24, [sp, #16*2]
    ldp x25, x26, [sp, #16*3]
    ldp x27, x28, [sp, #16*4]
    ldp x29, x30, [sp, #16*5]
    add sp, sp, #(13*8)
    ret
